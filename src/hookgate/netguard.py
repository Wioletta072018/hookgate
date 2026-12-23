from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx

_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")


class DestinationRefused(Exception):
    """The destination points at a private, loopback or otherwise internal address."""


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_global) and not ip.is_multicast


async def public_addresses(host: str, port: int) -> list[str]:
    """Every address of ``host``; refused unless all of them are public."""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise httpcore.ConnectError(f"немає такого імені {host} ({exc})") from exc
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    private = [address for address in addresses if not is_public(address)]
    if private or not addresses:
        found = f" ({private[0]})" if private else ""
        raise DestinationRefused(f"{host} вказує на внутрішню адресу{found}")
    return addresses


def check_url(url: str, *, allow_http: bool, allow_private: bool) -> str:
    """A destination URL that is safe to save; raises ValueError with the reason."""
    parts = urlsplit(url.strip())
    if parts.scheme not in ("https", "http"):
        raise ValueError("адреса отримувача має починатися з https://")
    if parts.scheme == "http" and not allow_http:
        raise ValueError(
            "дозволено лише https: вебхуки містять платіжні дані "
            "(для розробки: HOOKGATE_ALLOW_HTTP_DESTINATIONS=true)"
        )
    if not parts.hostname:
        raise ValueError("в адресі немає імені сервера")
    if parts.username or parts.password:
        raise ValueError("логін і пароль в адресі потраплять у журнали; використайте підпис")
    if parts.fragment:
        raise ValueError("фрагмент (#...) в адресі не надсилається серверу")
    try:
        _ = parts.port
    except ValueError:
        raise ValueError("неправильний порт в адресі") from None
    if not allow_private:
        host = parts.hostname.lower()
        try:
            private = not is_public(host)
        except ValueError:  # a name, not an address: checked again when connecting
            private = host == "localhost" or host.endswith(_PRIVATE_SUFFIXES)
        if private:
            raise ValueError(
                "адреса веде у внутрішню мережу; для розробки: "
                "HOOKGATE_ALLOW_PRIVATE_DESTINATIONS=true"
            )
    return url.strip()


class GuardedBackend(httpcore.AsyncNetworkBackend):
    """Opens TCP connections only to public addresses, the ones that were checked."""

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        last: Exception | None = None
        for address in await public_addresses(host, port):
            try:
                return await self._inner.connect_tcp(
                    address, port, timeout, local_address, socket_options
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
        raise last or httpcore.ConnectError(f"немає з'єднання з {host}")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise DestinationRefused("unix-сокет не може бути отримувачем")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class GuardedTransport(httpx.AsyncHTTPTransport):
    """httpx's transport with the guarded backend. httpx gives no way to pass a network
    backend, so the connection pool it built is replaced by the same pool with ours; the
    tests check that private addresses are really refused, in case httpx changes."""

    def __init__(self, *, max_connections: int, keepalive: int) -> None:
        super().__init__()
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(),
            max_connections=max_connections,
            max_keepalive_connections=keepalive,
            keepalive_expiry=5.0,
            network_backend=GuardedBackend(),
        )
