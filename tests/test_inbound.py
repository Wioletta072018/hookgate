from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from hookgate.inbound import (
    InboundRequest,
    SourceConfig,
    VerificationError,
    check_secret,
    clean_type,
    decode_whsec,
    json_pointer,
    liqpay_signature,
    standard_signature,
    verify,
)
from hookgate.models import Scheme

NOW = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)
WHSEC = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"


def request(body: bytes, **headers: str) -> InboundRequest:
    return InboundRequest(
        headers={k.replace("_", "-"): v for k, v in headers.items()}, body=body, now=NOW
    )


def test_standard_webhooks_reference_vector() -> None:
    """The test vector of the Standard Webhooks libraries."""
    signature = standard_signature(
        decode_whsec(WHSEC), "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330, b'{"test": 2432232314}'
    )
    assert signature == "g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="


def standard(body: bytes, msg_id: str = "msg_1", at: datetime = NOW, *extra: str) -> InboundRequest:
    ts = int(at.timestamp())
    signature = standard_signature(decode_whsec(WHSEC), msg_id, ts, body)
    signatures = " ".join([*extra, f"v1,{signature}"])
    return request(body, webhook_id=msg_id, webhook_timestamp=str(ts), webhook_signature=signatures)


SOURCE = SourceConfig("crm", Scheme.STANDARD, WHSEC)


def test_standard_accepts_a_signed_event_and_reads_its_type() -> None:
    body = b'{"type": "order.paid", "timestamp": "2026-12-03T09:59:00Z", "data": {"id": 7}}'
    verified = verify(standard(body), SOURCE)
    assert (verified.external_id, verified.event_type) == ("msg_1", "order.paid")
    assert verified.occurred_at == datetime(2026, 12, 3, 9, 59, tzinfo=UTC)


def test_standard_accepts_any_matching_signature_during_rotation() -> None:
    body = b'{"type": "a"}'
    assert verify(standard(body, "msg_2", NOW, "v1,bm90IGl0", "v2a,c29tZXRoaW5n"), SOURCE)


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda: standard(b"{}", "msg_1", NOW - timedelta(minutes=6)), "outside"),
        (lambda: standard(b"{}", "msg_1", NOW + timedelta(minutes=6)), "outside"),
        (lambda: request(b"{}", webhook_id="msg_1"), "missing"),
        (lambda: standard(b"{}", "msg.1"), "dot"),
        (
            lambda: InboundRequest(standard(b'{"type": "a"}').headers, b'{"type": "b"}', NOW),
            "mismatch",
        ),
    ],
)
def test_standard_refusals(make: object, reason: str) -> None:
    with pytest.raises(VerificationError, match=reason):
        verify(make(), SOURCE)  # type: ignore[operator]


def test_standard_keeps_a_body_that_is_not_json() -> None:
    verified = verify(standard(b"\x00\x01 binary"), SOURCE)
    assert verified.event_type == "message"
    assert base64.b64decode(verified.data["body_base64"]) == b"\x00\x01 binary"


def test_hmac_header_with_and_without_prefix_and_pointers() -> None:
    secret = "a-long-shared-secret-123"
    source = SourceConfig(
        "shop",
        Scheme.HMAC_SHA256,
        secret,
        {"header": "X-Hub-Signature-256", "id_pointer": "/event/id", "type_pointer": "/event/kind"},
    )
    body = b'{"event": {"id": 42, "kind": "order.created"}}'
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    for value in (digest, f"sha256={digest}", digest.upper()):
        verified = verify(request(body, x_hub_signature_256=value), source)
        assert (verified.external_id, verified.event_type) == ("42", "order.created")
    with pytest.raises(VerificationError, match="mismatch"):
        verify(request(body + b" ", x_hub_signature_256=digest), source)


def test_hmac_without_an_id_uses_the_body_hash() -> None:
    secret = "a-long-shared-secret-123"
    source = SourceConfig("shop", Scheme.HMAC_SHA256, secret)
    body = b"[1, 2, 3]"
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    verified = verify(request(body, x_signature_256=digest), source)
    assert verified.external_id == "sha256:" + hashlib.sha256(body).hexdigest()


def test_hmac_like_github_and_shopify() -> None:
    """GitHub: hex with sha256=, id and event in headers. Shopify and WooCommerce: base64."""
    secret = "a-long-shared-secret-123"
    body = b'{"action": "opened", "number": 7}'
    digest = hmac.new(secret.encode(), body, hashlib.sha256).digest()
    github = SourceConfig(
        "github",
        Scheme.HMAC_SHA256,
        secret,
        {"header": "x-hub-signature-256", "id_header": "X-GitHub-Delivery",
         "type_header": "X-GitHub-Event"},
    )  # fmt: skip
    verified = verify(
        request(
            body,
            x_hub_signature_256="sha256=" + digest.hex(),
            x_github_delivery="72d3162e-cc78-11e3-81ab-4c9367dc0958",
            x_github_event="pull_request",
        ),
        github,
    )
    assert verified.external_id == "72d3162e-cc78-11e3-81ab-4c9367dc0958"
    assert verified.event_type == "pull_request"
    with pytest.raises(VerificationError, match="x-github-delivery") as missing:
        verify(request(body, x_hub_signature_256=digest.hex(), x_github_event="push"), github)
    assert missing.value.status == 400
    shopify = SourceConfig(
        "shop", Scheme.HMAC_SHA256, secret,
        {"header": "x-shopify-hmac-sha256", "id_header": "x-shopify-webhook-id",
         "type_header": "x-shopify-topic"},
    )  # fmt: skip
    verified = verify(
        request(
            body,
            x_shopify_hmac_sha256=base64.b64encode(digest).decode(),
            x_shopify_webhook_id="b54557e4-bdd9-4b37-8a5f-bf7d70bcd043",
            x_shopify_topic="orders/paid",
        ),
        shopify,
    )
    assert verified.event_type == "orders_paid"
    with pytest.raises(VerificationError, match="mismatch"):
        bad = base64.b64encode(hmac.new(b"other", body, hashlib.sha256).digest()).decode()
        verify(request(body, x_shopify_hmac_sha256=bad, x_shopify_webhook_id="x"), shopify)


def liqpay_form(payment: dict[str, object], key: str) -> bytes:
    data = base64.b64encode(json.dumps(payment).encode()).decode()
    # As LiqPay's PHP SDK does it: base64_encode(sha1($private_key . $data . $private_key, 1))
    signature = base64.b64encode(hashlib.sha1((key + data + key).encode()).digest()).decode()
    return urlencode({"data": data, "signature": signature}).encode()


LIQPAY = SourceConfig("shop", Scheme.LIQPAY, "sandbox_private_key_for_tests_01")


def test_liqpay_callback() -> None:
    payment = {"action": "pay", "status": "success", "payment_id": 77, "order_id": "A-1"}
    verified = verify(request(liqpay_form(payment, LIQPAY.secret)), LIQPAY)
    assert (verified.external_id, verified.event_type) == ("77:success", "liqpay.success")
    assert verified.data == payment
    assert (
        liqpay_signature(LIQPAY.secret, "abc")
        == base64.b64encode(
            hashlib.sha1(f"{LIQPAY.secret}abc{LIQPAY.secret}".encode()).digest()
        ).decode()
    )


def test_liqpay_refusals() -> None:
    payment = {"status": "success", "payment_id": 77}
    with pytest.raises(VerificationError, match="mismatch"):
        verify(request(liqpay_form(payment, "sandbox_another_key_000000000")), LIQPAY)
    with pytest.raises(VerificationError, match="missing"):
        verify(request(b"data=abc"), LIQPAY)
    with pytest.raises(VerificationError) as error:
        verify(request(liqpay_form({"status": "success"}, LIQPAY.secret)), LIQPAY)
    assert error.value.status == 400


@pytest.fixture(scope="module")
def mono_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def mono_public(key: ec.EllipticCurvePrivateKey, as_api: bool = True) -> str:
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(pem).decode() if as_api else pem.decode()


def mono_signed(key: ec.EllipticCurvePrivateKey, body: bytes) -> InboundRequest:
    return request(
        body, x_sign=base64.b64encode(key.sign(body, ec.ECDSA(hashes.SHA256()))).decode()
    )


def test_monobank_invoice(mono_key: ec.EllipticCurvePrivateKey) -> None:
    body = json.dumps(
        {
            "invoiceId": "p2_9ZgpZVsl3",
            "status": "success",
            "amount": 4200,
            "ccy": 980,
            "modifiedDate": "2026-12-03T09:00:00Z",
        }
    ).encode()
    for public in (mono_public(mono_key), mono_public(mono_key, as_api=False)):
        verified = verify(mono_signed(mono_key, body), SourceConfig("m", Scheme.MONOBANK, public))
        assert verified.external_id == "p2_9ZgpZVsl3:success:2026-12-03T09:00:00Z"
        assert verified.event_type == "monobank.invoice.success"
        assert verified.occurred_at == datetime(2026, 12, 3, 9, tzinfo=UTC)


def test_monobank_refusals(mono_key: ec.EllipticCurvePrivateKey) -> None:
    source = SourceConfig("m", Scheme.MONOBANK, mono_public(mono_key))
    body = b'{"invoiceId": "x", "status": "success"}'
    signed = mono_signed(mono_key, body)
    with pytest.raises(VerificationError, match="mismatch"):
        verify(InboundRequest(signed.headers, body + b" ", NOW), source)
    with pytest.raises(VerificationError, match="missing X-Sign"):
        verify(request(body), source)
    with pytest.raises(VerificationError, match="not base64"):
        verify(request(body, x_sign="%%%"), source)
    with pytest.raises(VerificationError) as error:
        verify(mono_signed(mono_key, b'{"status": "success"}'), source)
    assert error.value.status == 400


def test_mono_statement_token_and_item() -> None:
    source = SourceConfig("bank", Scheme.MONO_STATEMENT, "url-token-0123456789abcdef")
    body = json.dumps(
        {
            "type": "StatementItem",
            "data": {"account": "a", "statementItem": {"id": "ZuHWzqkKGVo=", "time": 1796291200}},
        }
    ).encode()
    good = InboundRequest({}, body, NOW, path_token=source.secret)
    verified = verify(good, source)
    assert (verified.external_id, verified.event_type) == (
        "ZuHWzqkKGVo=",
        "monobank.statement.item",
    )
    assert verified.occurred_at == datetime.fromtimestamp(1796291200, UTC)
    for token in (None, "url-token-0123456789abcdeX"):
        with pytest.raises(VerificationError, match="token"):
            verify(InboundRequest({}, body, NOW, path_token=token), source)


def test_token_scheme_with_pointers() -> None:
    source = SourceConfig(
        "np", Scheme.TOKEN, "url-token-0123456789abcdef", {"type_pointer": "/event"}
    )
    verified = verify(
        InboundRequest(
            {}, b'{"id": "9", "event": "parcel/moved"}', NOW, "url-token-0123456789abcdef"
        ),
        source,
    )
    assert (verified.external_id, verified.event_type) == ("9", "parcel_moved")


def test_json_pointer_and_type_cleaning() -> None:
    doc = {"a/b": {"m~n": [10, {"x": 1}]}}
    assert json_pointer(doc, "/a~1b/m~0n/1/x") == 1
    assert json_pointer(doc, "/missing/x") is None
    assert json_pointer(doc, "/a~1b/m~0n/9") is None
    assert clean_type("order paid <script>") == "order_paid_script"
    assert clean_type(None) == "message"
    assert len(clean_type("x" * 500)) == 200


@pytest.mark.parametrize(
    ("scheme", "secret"),
    [
        (Scheme.STANDARD, "whsec_not base64"),
        (Scheme.STANDARD, "whsec_c2hvcnQ="),
        (Scheme.MONOBANK, "not a key"),
        (Scheme.LIQPAY, "short"),
    ],
)
def test_unusable_secrets_are_refused(scheme: Scheme, secret: str) -> None:
    with pytest.raises(ValueError):
        check_secret(scheme, secret)
