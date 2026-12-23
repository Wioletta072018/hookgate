from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any
from urllib.parse import parse_qs

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .models import Scheme

_TYPE_CHARS = re.compile(r"[^A-Za-z0-9_.:-]+")


class VerificationError(Exception):
    """The request is refused. ``status`` is 401 for a failed check, 400 for a malformed
    request; ``reason`` is short and safe to log (never contains secrets)."""

    def __init__(self, reason: str, status: int = 401) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True)
class InboundRequest:
    headers: Mapping[str, str]  # lower-case names
    body: bytes
    now: datetime
    path_token: str | None = None
    tolerance_s: int = 300


@dataclass(frozen=True)
class SourceConfig:
    """A source with its secret decrypted, as the verifiers need it."""

    slug: str
    scheme: Scheme
    secret: str
    options: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Verified:
    external_id: str
    event_type: str
    data: Any
    occurred_at: datetime | None = None


def body_sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def clean_type(value: object, default: str = "message") -> str:
    text = _TYPE_CHARS.sub("_", str(value)).strip("_.") if value not in (None, "") else ""
    return (text or default)[:200]


def json_pointer(document: Any, pointer: str) -> Any:
    """RFC 6901: "/data/id" → document["data"]["id"]; None when any step is missing."""
    if pointer in ("", "/"):
        return document
    current = document
    for raw in pointer.lstrip("/").split("/"):
        part = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


def _json(body: bytes) -> Any:
    try:
        return json.loads(body)
    except (UnicodeDecodeError, ValueError):
        raise VerificationError("body is not JSON", 400) from None


def _json_or_raw(body: bytes, content_type: str = "") -> Any:
    try:
        return json.loads(body)
    except (UnicodeDecodeError, ValueError):
        return {"content_type": content_type, "body_base64": base64.b64encode(body).decode()}


def _iso(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _external_id(value: Any) -> str:
    text = str(value)
    if not text or len(text) > 255:
        raise VerificationError("event id is empty or longer than 255 characters", 400)
    return text


def _pointed(data: Any, body: bytes, options: Mapping[str, Any]) -> tuple[str, str]:
    """Event id and type found by the source's JSON pointers; without an id, the body hash
    (an identical body is then the same event)."""
    found = json_pointer(data, str(options.get("id_pointer", "/id")))
    external = str(found) if found not in (None, "") else f"sha256:{body_sha256(body)}"
    event_type = clean_type(json_pointer(data, str(options.get("type_pointer", "/type"))))
    return _external_id(external), event_type


# --- Standard Webhooks ------------------------------------------------------------------


def decode_whsec(secret: str) -> bytes:
    try:
        key = base64.b64decode(secret.removeprefix("whsec_"), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("секрет Standard Webhooks — whsec_ і ключ у base64") from None
    if len(key) < 16:
        raise ValueError("ключ Standard Webhooks коротший за 16 байтів")
    return key


def standard_signature(key: bytes, msg_id: str, timestamp: int, body: bytes) -> str:
    signed = f"{msg_id}.{timestamp}.".encode() + body
    return base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()


def verify_standard(request: InboundRequest, source: SourceConfig) -> Verified:
    msg_id = request.headers.get("webhook-id", "")
    raw_ts = request.headers.get("webhook-timestamp", "")
    signatures = request.headers.get("webhook-signature", "")
    if not (msg_id and raw_ts and signatures):
        raise VerificationError("missing webhook-id, webhook-timestamp or webhook-signature")
    if "." in msg_id:
        raise VerificationError("webhook-id must not contain a dot", 400)
    try:
        timestamp = int(raw_ts)
    except ValueError:
        raise VerificationError("webhook-timestamp is not a Unix time") from None
    if abs(request.now.timestamp() - timestamp) > request.tolerance_s:
        raise VerificationError("webhook-timestamp is outside the allowed window")
    expected = standard_signature(decode_whsec(source.secret), msg_id, timestamp, request.body)
    candidates = [part.partition(",") for part in signatures.split()]
    if not any(
        version == "v1" and hmac.compare_digest(value.encode(), expected.encode())
        for version, _, value in candidates
    ):
        raise VerificationError("signature mismatch")
    data = _json_or_raw(request.body, request.headers.get("content-type", ""))
    event_type = clean_type(data.get("type") if isinstance(data, dict) else None)
    occurred = _iso(data.get("timestamp")) if isinstance(data, dict) else None
    return Verified(_external_id(msg_id), event_type, data, occurred)


# --- HMAC-SHA256 in a header ---------------------------------------------------------------


def verify_hmac(request: InboundRequest, source: SourceConfig) -> Verified:
    """HMAC-SHA256 of the body in a header, hex (``sha256=`` prefix optional, as GitHub) or
    base64 (as Shopify and WooCommerce). The event id and type come from headers
    (``id_header``, ``type_header``) or JSON pointers into the body."""
    options = source.options
    header = str(options.get("header", "x-signature-256")).lower()
    value = request.headers.get(header, "").strip()
    if not value:
        raise VerificationError(f"missing {header} header")
    given = value.split("=", 1)[1] if value.lower().startswith("sha256=") else value
    digest = hmac.new(source.secret.encode(), request.body, hashlib.sha256).digest()
    if not (
        hmac.compare_digest(given.lower().encode(), digest.hex().encode())
        or hmac.compare_digest(given.encode(), base64.b64encode(digest))
    ):
        raise VerificationError("signature mismatch")
    data = _json_or_raw(request.body, request.headers.get("content-type", ""))
    external, event_type = _pointed(data, request.body, options)
    if options.get("id_header"):
        external = _external_id(_header(request, str(options["id_header"])))
    if options.get("type_header"):
        event_type = clean_type(_header(request, str(options["type_header"])))
    return Verified(external, event_type, data)


def _header(request: InboundRequest, name: str) -> str:
    value = request.headers.get(name.lower(), "").strip()
    if not value:
        raise VerificationError(f"missing {name.lower()} header", 400)
    return value


# --- LiqPay -----------------------------------------------------------------------------


def liqpay_signature(private_key: str, data: str) -> str:
    digest = hashlib.sha1((private_key + data + private_key).encode()).digest()  # noqa: S324 - LiqPay's protocol
    return base64.b64encode(digest).decode()


def verify_liqpay(request: InboundRequest, source: SourceConfig) -> Verified:
    try:
        form = parse_qs(request.body.decode("ascii"), keep_blank_values=True)
    except UnicodeDecodeError:
        raise VerificationError("body is not a form", 400) from None
    data = (form.get("data") or [""])[0]
    signature = (form.get("signature") or [""])[0]
    if not data or not signature:
        raise VerificationError("missing data or signature")
    expected = liqpay_signature(source.secret, data)
    if not hmac.compare_digest(signature.encode(), expected.encode()):
        raise VerificationError("signature mismatch")
    try:
        payload = json.loads(base64.b64decode(data, validate=True))
    except (binascii.Error, ValueError):
        raise VerificationError("data is not base64 JSON", 400) from None
    if not isinstance(payload, dict):
        raise VerificationError("data is not a JSON object", 400)
    status = clean_type(payload.get("status"), "unknown")
    key = payload.get("payment_id") or payload.get("order_id")
    if key in (None, ""):
        raise VerificationError("no payment_id or order_id in data", 400)
    return Verified(_external_id(f"{key}:{status}"), f"liqpay.{status}", payload)


# --- monobank acquiring ------------------------------------------------------------------


@lru_cache(maxsize=64)
def load_monobank_key(text: str) -> ec.EllipticCurvePublicKey:
    """The key as monobank returns it (base64 of a PEM block), or the PEM itself."""
    raw = text.strip()
    try:
        pem = raw.encode() if "BEGIN PUBLIC KEY" in raw else base64.b64decode(raw, validate=True)
        key = serialization.load_pem_public_key(pem)
    except (binascii.Error, ValueError):
        raise ValueError("ключ monobank — PEM або base64 від PEM, як його віддає API") from None
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise ValueError("ключ monobank має бути ключем ECDSA")
    return key


def verify_monobank(request: InboundRequest, source: SourceConfig) -> Verified:
    sign = request.headers.get("x-sign", "")
    if not sign:
        raise VerificationError("missing X-Sign header")
    try:
        signature = base64.b64decode(sign, validate=True)
    except (binascii.Error, ValueError):
        raise VerificationError("X-Sign is not base64") from None
    try:
        load_monobank_key(source.secret).verify(signature, request.body, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise VerificationError("signature mismatch") from None
    payload = _json(request.body)
    if not isinstance(payload, dict) or not payload.get("invoiceId") or not payload.get("status"):
        raise VerificationError("no invoiceId or status", 400)
    status = clean_type(payload["status"], "unknown")
    modified = payload.get("modifiedDate")
    external = _external_id(f"{payload['invoiceId']}:{status}:{modified or ''}")
    return Verified(external, f"monobank.invoice.{status}", payload, _iso(modified))


# --- providers that cannot sign: a token in the URL -------------------------------------------


def _check_token(request: InboundRequest, source: SourceConfig) -> None:
    given = (request.path_token or "").encode()
    if not given or not hmac.compare_digest(given, source.secret.encode()):
        raise VerificationError("wrong or missing URL token")


def verify_mono_statement(request: InboundRequest, source: SourceConfig) -> Verified:
    _check_token(request, source)
    payload = _json(request.body)
    item = json_pointer(payload, "/data/statementItem")
    if not isinstance(item, dict) or not item.get("id"):
        raise VerificationError("no data.statementItem.id", 400)
    occurred = None
    if isinstance(item.get("time"), int):
        occurred = datetime.fromtimestamp(item["time"], UTC)
    return Verified(_external_id(item["id"]), "monobank.statement.item", payload, occurred)


def verify_token(request: InboundRequest, source: SourceConfig) -> Verified:
    _check_token(request, source)
    data = _json_or_raw(request.body, request.headers.get("content-type", ""))
    external, event_type = _pointed(data, request.body, source.options)
    return Verified(external, event_type, data)


VERIFIERS: dict[Scheme, Callable[[InboundRequest, SourceConfig], Verified]] = {
    Scheme.STANDARD: verify_standard,
    Scheme.HMAC_SHA256: verify_hmac,
    Scheme.LIQPAY: verify_liqpay,
    Scheme.MONOBANK: verify_monobank,
    Scheme.MONO_STATEMENT: verify_mono_statement,
    Scheme.TOKEN: verify_token,
}


def verify(request: InboundRequest, source: SourceConfig) -> Verified:
    return VERIFIERS[source.scheme](request, source)


def check_secret(scheme: Scheme, secret: str) -> None:
    """Refuse a source secret that can never verify anything, when the source is created."""
    if scheme is Scheme.STANDARD:
        decode_whsec(secret)
    elif scheme is Scheme.MONOBANK:
        load_monobank_key(secret)
    elif len(secret) < 16:
        raise ValueError("секрет коротший за 16 символів легко підібрати")
