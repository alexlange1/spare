"""Validation edge cases of the wire models."""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import TypeAdapter, ValidationError

from spare.protocol.common import ZERO_HASH, b64d, b64e
from spare.protocol.leases import Action, SwipeAction, SwipeDirection, TapAction
from spare.protocol.ledger import LeafKind, LedgerLeaf, parse_commitment_payload
from spare.protocol.receipts import Receipt, ReceiptBody, ReceiptKind

from .golden import leaf_json, receipt_body_json

HASH = "ab" * 32


def leaf(**changes: Any) -> LedgerLeaf:
    return LedgerLeaf.model_validate({**leaf_json(), **changes})


def adjustment(**changes: Any) -> LedgerLeaf:
    base = {"kind": "adjustment", "adj_seq": 1, "ref_period": 499_079, "billed_ms": 0, "amount_uusd": -5,
            "receipt_count": 0}
    return leaf(**{**base, **changes})


# ---- LedgerLeaf invariants -----------------------------------------------------------------------


def test_valid_lease_and_adjustment_leaves() -> None:
    assert leaf().kind is LeafKind.LEASE
    assert adjustment().kind is LeafKind.ADJUSTMENT
    assert adjustment(amount_uusd=0).amount_uusd == 0


@pytest.mark.parametrize(
    "changes",
    [
        {"adj_seq": 1},
        {"ref_period": 1},
        {"amount_uusd": -1, "billed_ms": 0},
        {"end_ms": 1_796_687_999_999},
        {"billed_ms": 181_001, "amount_uusd": 90_500},
        {"amount_uusd": 90_000},
        {"billed_ms": 24 * 3600 * 1000 + 1},
        {"period": -1},
        {"price_uusd_per_min": -1},
    ],
)
def test_lease_leaf_invariants(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        leaf(**changes)


@pytest.mark.parametrize(
    "changes",
    [{"adj_seq": 0}, {"ref_period": None}, {"amount_uusd": 1}, {"billed_ms": 1}, {"receipt_count": 1}],
)
def test_adjustment_invariants(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        adjustment(**changes)


def test_amount_is_floor_of_billed_time_times_price() -> None:
    assert leaf(billed_ms=1, amount_uusd=0).amount_uusd == 0  # 1 ms at 3 cents a minute rounds down
    assert leaf(billed_ms=2, amount_uusd=1).amount_uusd == 1
    with pytest.raises(ValidationError):
        leaf(billed_ms=1, amount_uusd=1)


@given(billed=st.integers(min_value=0, max_value=181_000), price=st.integers(min_value=0, max_value=10**7))
def test_property_amount_rule(billed: int, price: int) -> None:
    assert leaf(billed_ms=billed, price_uusd_per_min=price, amount_uusd=billed * price // 60_000)
    with pytest.raises(ValidationError):
        leaf(billed_ms=billed, price_uusd_per_min=price, amount_uusd=billed * price // 60_000 + 1)


def test_leaves_are_frozen_and_strict() -> None:
    lf = leaf()
    with pytest.raises(ValidationError):
        lf.billed_ms = 0  # type: ignore[misc]
    with pytest.raises(ValidationError):
        leaf(extra_field=1)
    with pytest.raises(ValidationError):
        leaf(v=2)


@pytest.mark.parametrize("bad", [HASH.upper(), "0x" + HASH[2:], HASH[:-1], HASH + "0", ""])
def test_hex64_fields_are_strict(bad: str) -> None:
    with pytest.raises(ValidationError):
        leaf(receipts_root=bad)


def test_bad_lease_id_and_ss58() -> None:
    with pytest.raises(ValidationError):
        leaf(lease_id="ls_" + "AB" * 12)
    with pytest.raises(ValidationError):
        leaf(miner_hotkey="0" * 48)  # '0' is not in the base58 alphabet


# ---- B64 -------------------------------------------------------------------------------------------


def receipt(sig: str) -> Receipt:
    return Receipt(body=ReceiptBody.model_validate(receipt_body_json()), sig=sig)


@pytest.mark.parametrize("sig", ["", "AAA", "A===", "AA AA", "AA\nAA", "!!!!", "AAAAA", "AA==AA=="])
def test_b64_rejects_invalid(sig: str) -> None:
    with pytest.raises(ValidationError):
        receipt(sig)


@pytest.mark.parametrize("sig", ["AAAA", "AA==", "MEUCIQ==", "+/+/"])
def test_b64_accepts_valid(sig: str) -> None:
    assert receipt(sig).sig == sig


@given(st.binary(min_size=1, max_size=200))
def test_property_b64_roundtrip(data: bytes) -> None:
    text = b64e(data)
    assert receipt(text).sig == text
    assert b64d(text) == data


def test_receipt_body_fields() -> None:
    body = ReceiptBody.model_validate(receipt_body_json())
    assert body.kind is ReceiptKind.TICK
    with pytest.raises(ValidationError):
        ReceiptBody.model_validate({**receipt_body_json(), "seq": -1})
    with pytest.raises(ValidationError):
        ReceiptBody.model_validate({**receipt_body_json(), "kind": "pause"})
    with pytest.raises(ValidationError):
        ReceiptBody.model_validate({**receipt_body_json(), "t_ms": 1.5})


# ---- actions -------------------------------------------------------------------------------------

ACTION = TypeAdapter(Action)


def test_tap_point_or_ref() -> None:
    assert TapAction(x=1, y=2).ref is None
    assert TapAction(ref="@e12").x is None
    for bad in ({"x": 1}, {"y": 1}, {}, {"x": 1, "y": 2, "ref": "@e1"}, {"ref": "e1"}, {"ref": "@e123456"},
                {"x": -1, "y": 0}, {"x": 10_001, "y": 0}):
        with pytest.raises(ValidationError):
            TapAction(**bad)


def test_swipe_direction_or_points() -> None:
    assert SwipeAction(direction=SwipeDirection.UP).x1 is None
    assert SwipeAction(x1=0, y1=0, x2=10, y2=10).direction is None
    for bad in ({}, {"x1": 0, "y1": 0, "x2": 1}, {"direction": "up", "x1": 0}, {"direction": "diagonal"},
                {"direction": "up", "duration_ms": 49}):
        with pytest.raises(ValidationError):
            SwipeAction(**bad)


def test_action_union_dispatches_on_action() -> None:
    assert isinstance(ACTION.validate_python({"action": "tap", "x": 3, "y": 4}), TapAction)
    swipe = ACTION.validate_python({"action": "swipe", "direction": "left"})
    assert isinstance(swipe, SwipeAction)
    with pytest.raises(ValidationError):
        ACTION.validate_python({"action": "shell", "cmd": "id"})
    with pytest.raises(ValidationError):
        ACTION.validate_python({"action": "open_url", "url": "file:///etc/passwd"})
    with pytest.raises(ValidationError):
        ACTION.validate_python({"action": "install_apk", "url": "http://insecure.example/app.apk"})


# ---- commitment payloads --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (f"sp1|7|{HASH}", (7, HASH)),
        (f"  sp1|7|{HASH}\n", (7, HASH)),
        (f"sp1|0|{ZERO_HASH}", (0, ZERO_HASH)),
        (f"sp1|{'9' * 12}|{HASH}", (999_999_999_999, HASH)),
        (f"sp1|{'9' * 13}|{HASH}", None),
        (f"sp1|7|{HASH.upper()}", None),
        (f"sp1|-7|{HASH}", None),
        (f"sp1|7|{HASH}|x", None),
        (f"sp2|7|{HASH}", None),
        ("", None),
    ],
)
def test_parse_commitment_payload_edges(data: str, expected: tuple[int, str] | None) -> None:
    assert parse_commitment_payload(data) == expected


def test_attestation_certificates_are_capped_at_16_kib() -> None:
    from spare.protocol.common import MAX_CERT_BYTES, CertB64

    certs = TypeAdapter(list[CertB64])
    assert certs.validate_python([b64e(b"\x30" * MAX_CERT_BYTES)])
    with pytest.raises(ValidationError):
        certs.validate_python([b64e(b"\x30" * (MAX_CERT_BYTES + 1))])
