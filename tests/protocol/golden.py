"""Golden vectors for every byte-level protocol function (shared with the Kotlin agent's tests).

File format (``golden_vectors.json``)::

    {"format": "spare-golden/1", "conventions": {...}, "vectors": [
        {"name": ..., "function": ..., "inputs": {...}, <outputs>}, ...]}

Input keys ending in ``_hex`` are byte strings in lower-case hex; ``body``, ``leaf``, ``header`` and
``value`` are JSON objects. Outputs: ``output_hex`` (bytes), ``output`` (string or parsed tuple as a list),
``output_utf8`` plus ``sha256_hex`` for canonical JSON.

Regenerate the file with ``SPARE_REGEN_GOLDEN=1 pytest tests/protocol/test_golden_vectors.py`` after an
intentional protocol change (and bump the relevant version tag).
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

from spare.crypto import p256
from spare.crypto.canonical import dumps
from spare.crypto.merkle import sorted_ascii_root
from spare.protocol.attest import (
    bundle_preimage,
    device_id_from_attestation,
    device_pub_from_spki,
    device_set_payload,
    enroll_challenge,
    nonce_preimage,
    parse_device_set_payload,
    serial_challenge,
)
from spare.protocol.hub import encode_frame
from spare.protocol.ledger import (
    LedgerLeaf,
    PeriodHeader,
    commitment_payload,
    header_sig_preimage,
    parse_commitment_payload,
)
from spare.protocol.receipts import ReceiptBody, receipt_preimage

FORMAT = "spare-golden/1"
CONVENTIONS = {
    "inputs_hex": "input keys ending in _hex are byte strings as lower-case hex",
    "strings": "string inputs are encoded as UTF-8 where a function concatenates them",
    "output_hex": "byte output as lower-case hex",
    "output": "string output, or a parsed tuple as a JSON list",
    "output_utf8": "canonical JSON text (sorted keys, no whitespace, UTF-8, no floats); sha256_hex is its hash",
}


def _seeded_hex(label: str) -> str:
    return hashlib.sha256(b"spare/golden/" + label.encode()).hexdigest()


def _spki_hex(label: str) -> str:
    return p256.spki_der_of(p256.derive_private_key(b"spare/golden/" + label.encode()).public_key()).hex()


MINER = "5GuuaQDBKqnzVpT8CkMcQuhC3U5gsKWFcrVHWeAy1cGnfi3u"  # //Spare/Miner/1
VALIDATOR = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"  # //Bob
GATEWAY_KEY = "5DPkoCC9u8i6NpPzNqUzCsUMoiYt64fRuqGeaEkHKfr16SqA"  # //Spare/Gateway
ANCHOR = _seeded_hex("anchor")
K_ID_SPKI = _spki_hex("k_id")
K_SER_SPKI = _spki_hex("k_ser")
DEVICE_PUB = device_pub_from_spki(bytes.fromhex(K_ID_SPKI))
LEASE_ID = "ls_0123456789abcdef01234567"
GATEWAY_NONCE = _seeded_hex("gateway_nonce")


def receipt_body_json() -> dict[str, Any]:
    return {
        "v": 1, "kind": "tick", "lease_id": LEASE_ID, "device_pub": DEVICE_PUB, "miner_hotkey": MINER,
        "seq": 3, "t_ms": 1_796_688_180_250, "served_ms": 180_000, "gateway_nonce": GATEWAY_NONCE,
    }


def leaf_json() -> dict[str, Any]:
    return {
        "v": 1, "kind": "lease", "lease_id": LEASE_ID, "adj_seq": 0, "ref_period": None, "period": 499_080,
        "miner_hotkey": MINER, "device_pub": DEVICE_PUB, "renter": _seeded_hex("renter"), "rail": "card",
        "payment_ref": _seeded_hex("payment"), "price_uusd_per_min": 30_000, "billed_ms": 179_999,
        "amount_uusd": 89_999, "demand_class": "pixel-8a", "start_ms": 1_796_688_000_000,
        "end_ms": 1_796_688_181_000, "receipts_root": _seeded_hex("receipts"), "receipt_count": 5,
        "gateway_nonce": GATEWAY_NONCE, "alloc": "filter", "filter_model": "pixel-8a", "filter_country": "DE",
        "filter_android_min": None, "candidate_count": 2, "candidates_root": _seeded_hex("candidates"),
    }


def _header() -> dict[str, Any]:
    return {
        "v": 1, "netuid": 2, "period": 499_080, "period_ms": 3_600_000, "start_ms": 1_796_688_000_000,
        "end_ms": 1_796_691_600_000, "leaf_count": 1, "root": _seeded_hex("root"), "prev": _seeded_hex("prev"),
        "revenue_uusd": {"card": 89_999}, "demand": {"pixel-8a": {"served_renters": 1, "unmet_renters": 0}},
        "demand_window": {"pixel-8a": {"served_renters": 4, "unmet_renters": 1}},
        "up_ms": 3_598_750, "available_root": _seeded_hex("available"), "available_count": 3,
        "buybacks": [{"kind": "stake_burn", "block": 7_200, "extrinsic_index": 2, "hotkey": MINER,
                      "amount_rao": 1_000_000, "first_period": 499_050, "last_period": 499_079}],
        "gamma_spent_cum_uusd": 2_500_000, "gamma_block": 7_190, "gamma_revenue_cum_uusd": 1_250_000,
        "gateway_key": GATEWAY_KEY,
    }


def _canonical(value: Any) -> dict[str, str]:
    data = dumps(value)
    return {"output_utf8": data.decode("utf-8"), "sha256_hex": hashlib.sha256(data).hexdigest()}


def _hex(data: bytes) -> dict[str, str]:
    return {"output_hex": data.hex()}


def _text(value: Any) -> dict[str, Any]:
    return {"output": list(value) if isinstance(value, tuple) else value}


def _b(inputs: dict[str, Any], key: str) -> bytes:
    return bytes.fromhex(inputs[key])


COMPUTE: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "enroll_challenge": lambda i: _hex(enroll_challenge(i["miner_hotkey"])),
    "serial_challenge": lambda i: _hex(
        serial_challenge(i["anchor_block_hash_hex"], i["miner_hotkey"], _b(i, "identity_spki_der_hex"), i["id_flags"])
    ),
    "bundle_preimage": lambda i: _hex(
        bundle_preimage(i["anchor_block_hash_hex"], i["miner_hotkey"], _b(i, "serial_spki_der_hex"))
    ),
    "nonce_preimage": lambda i: _hex(nonce_preimage(i["nonce_hex"], i["validator_hotkey"], i["device_pub"])),
    "device_pub_from_spki": lambda i: _text(device_pub_from_spki(_b(i, "spki_der_hex"))),
    "device_id_from_attestation": lambda i: _text(
        device_id_from_attestation(i["manufacturer"], i["model"], i["serial"])
    ),
    "receipt_preimage": lambda i: _hex(receipt_preimage(ReceiptBody.model_validate(i["body"]))),
    "canonical_receipt_body": lambda i: _canonical(ReceiptBody.model_validate(i["body"])),
    "canonical_ledger_leaf": lambda i: _canonical(LedgerLeaf.model_validate(i["leaf"])),
    "canonical_period_header": lambda i: _canonical(PeriodHeader.model_validate(i["header"])),
    "canonical_json": lambda i: _canonical(i["value"]),
    "header_sig_preimage": lambda i: _hex(header_sig_preimage(i["header_hash_hex"])),
    "commitment_payload": lambda i: _text(commitment_payload(i["period"], i["header_hash_hex"])),
    "parse_commitment_payload": lambda i: _text(parse_commitment_payload(i["data"])),
    "device_set_payload": lambda i: _text(device_set_payload(i["attest_period"], i["count"], i["root_hex"])),
    "parse_device_set_payload": lambda i: _text(parse_device_set_payload(i["data"])),
    "sorted_ascii_root": lambda i: _text(sorted_ascii_root(i["items"])),
    "encode_frame": lambda i: _hex(encode_frame(i["lease_id"], i["t_ms"], _b(i, "jpeg_hex"))),
}


def _inputs() -> list[tuple[str, str, dict[str, Any]]]:
    device_pubs = [device_pub_from_spki(bytes.fromhex(_spki_hex(f"phone/{i}"))) for i in range(3)]
    set_root = sorted_ascii_root(device_pubs)
    header_hash = _seeded_hex("header")
    return [
        ("enroll_challenge", "enroll_challenge", {"miner_hotkey": MINER}),
        ("serial_challenge", "serial_challenge", {
            "anchor_block_hash_hex": ANCHOR, "miner_hotkey": MINER, "identity_spki_der_hex": K_ID_SPKI,
            "id_flags": 3}),
        ("serial_challenge_base_info_only", "serial_challenge", {
            "anchor_block_hash_hex": ANCHOR, "miner_hotkey": MINER, "identity_spki_der_hex": K_ID_SPKI,
            "id_flags": 1}),
        ("bundle_preimage", "bundle_preimage", {
            "anchor_block_hash_hex": ANCHOR, "miner_hotkey": MINER, "serial_spki_der_hex": K_SER_SPKI}),
        ("nonce_preimage", "nonce_preimage", {
            "nonce_hex": _seeded_hex("nonce"), "validator_hotkey": VALIDATOR, "device_pub": DEVICE_PUB}),
        ("device_pub_from_spki", "device_pub_from_spki", {"spki_der_hex": K_ID_SPKI}),
        ("device_id_pixel", "device_id_from_attestation", {
            "manufacturer": "Google", "model": "Pixel 8a", "serial": "SPARETEST0001"}),
        ("device_id_samsung", "device_id_from_attestation", {
            "manufacturer": "samsung", "model": "SM-S921B", "serial": "R5SPARETEST02"}),
        ("receipt_preimage", "receipt_preimage", {"body": receipt_body_json()}),
        ("canonical_receipt_body", "canonical_receipt_body", {"body": receipt_body_json()}),
        ("canonical_ledger_leaf", "canonical_ledger_leaf", {"leaf": leaf_json()}),
        ("canonical_period_header", "canonical_period_header", {"header": _header()}),
        ("canonical_json_mixed", "canonical_json", {"value": {
            "z": [3, -2, 9_007_199_254_740_991, True, None, {}, []], "a": "Zürich ✓ \"quoted\" \\ \n",
            "c": "\u0001\u001f\t\u007f\u2028", "m": {"b": 1, "a": {"c": "x"}}, "B": False}}),
        ("header_sig_preimage", "header_sig_preimage", {"header_hash_hex": header_hash}),
        ("commitment_payload", "commitment_payload", {"period": 499_080, "header_hash_hex": header_hash}),
        ("parse_commitment_payload", "parse_commitment_payload", {"data": f"sp1|499080|{header_hash}"}),
        ("parse_commitment_payload_rejects", "parse_commitment_payload", {"data": f"sp1|499080|{header_hash[:-1]}"}),
        ("device_set_root", "sorted_ascii_root", {"items": device_pubs}),
        ("device_set_payload", "device_set_payload", {"attest_period": 812, "count": 3, "root_hex": set_root}),
        ("parse_device_set_payload", "parse_device_set_payload", {"data": f"sd1|812|3|{set_root}"}),
        ("encode_frame", "encode_frame", {"lease_id": LEASE_ID, "t_ms": 1_796_688_000_123, "jpeg_hex": "ffd8ffd9"}),
    ]


def build_vectors() -> dict[str, Any]:
    """The complete golden-vector document, computed from the current protocol code."""
    vectors = [
        {"name": name, "function": fn, "inputs": inputs, **COMPUTE[fn](inputs)} for name, fn, inputs in _inputs()
    ]
    return {"format": FORMAT, "conventions": CONVENTIONS, "vectors": vectors}


def recompute(vector: dict[str, Any]) -> dict[str, Any]:
    """Outputs of one stored vector recomputed from its stored inputs."""
    return COMPUTE[vector["function"]](vector["inputs"])
