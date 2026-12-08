"""Golden vectors: fixed inputs -> fixed bytes for every preimage, hash and payload of the protocol.

The Kotlin agent reuses ``golden_vectors.json`` for byte-equality tests. Set ``SPARE_REGEN_GOLDEN=1`` to
rewrite the file after an intentional protocol change.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from spare.crypto.canonical import dumps
from spare.protocol.attest import TAG_ENROLL, TAG_NONCE
from spare.protocol.ledger import TAG_HEADER
from spare.protocol.receipts import TAG_RECEIPT

from .golden import COMPUTE, build_vectors, recompute

GOLDEN = Path(__file__).with_name("golden_vectors.json")


def _write(doc: dict[str, Any]) -> None:
    GOLDEN.write_text(json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")


if os.environ.get("SPARE_REGEN_GOLDEN") == "1":
    _write(build_vectors())


def _load() -> dict[str, Any]:
    return json.loads(GOLDEN.read_text(encoding="utf-8"))


VECTORS = _load()["vectors"]


def test_file_format() -> None:
    doc = _load()
    assert doc["format"] == "spare-golden/1"
    names = [v["name"] for v in VECTORS]
    assert len(names) == len(set(names))
    assert {v["function"] for v in VECTORS} == set(COMPUTE)


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_vector_recomputes(vector: dict[str, Any]) -> None:
    expected = {k: v for k, v in vector.items() if k not in ("name", "function", "inputs")}
    assert recompute(vector) == expected


def test_file_matches_generator() -> None:
    assert _load() == build_vectors(), "protocol bytes changed: regenerate with SPARE_REGEN_GOLDEN=1 if intended"


CANONICAL_VECTORS = [v for v in VECTORS if v["function"].startswith("canonical_")]


@pytest.mark.parametrize("vector", CANONICAL_VECTORS, ids=[v["name"] for v in CANONICAL_VECTORS])
def test_canonical_inputs_are_complete(vector: dict[str, Any]) -> None:
    """The Kotlin agent canonicalizes a stored input as it is, without the Python model's defaults, so every
    canonical vector's input must already be the complete object."""
    (value,) = vector["inputs"].values()
    assert dumps(value).decode("utf-8") == vector["output_utf8"]


def _by_name(name: str) -> dict[str, Any]:
    return next(v for v in VECTORS if v["name"] == name)


def test_vectors_follow_the_documented_formulas() -> None:
    """Independent spot checks so the file is not only self-consistent."""
    enroll = _by_name("enroll_challenge")
    assert enroll["output_hex"] == hashlib.sha256(TAG_ENROLL + enroll["inputs"]["miner_hotkey"].encode()).hexdigest()

    nonce = _by_name("nonce_preimage")
    i = nonce["inputs"]
    assert nonce["output_hex"] == (
        TAG_NONCE + bytes.fromhex(i["nonce_hex"]) + i["validator_hotkey"].encode() + i["device_pub"].encode()
    ).hex()

    receipt = _by_name("receipt_preimage")
    canonical = _by_name("canonical_receipt_body")
    assert receipt["output_hex"] == (TAG_RECEIPT + canonical["output_utf8"].encode()).hex()

    sig = _by_name("header_sig_preimage")
    assert sig["output_hex"] == (TAG_HEADER + bytes.fromhex(sig["inputs"]["header_hash_hex"])).hex()

    header = _by_name("canonical_period_header")
    assert header["sha256_hex"] == hashlib.sha256(header["output_utf8"].encode()).hexdigest()

    mixed = _by_name("canonical_json_mixed")["output_utf8"]
    assert mixed.startswith('{"B":false,"a":"Zürich ✓ \\"quoted\\" \\\\ \\n"')
    assert '"c":"\\u0001\\u001f\\t\x7f\u2028"' in mixed  # only C0 controls are escaped

    assert _by_name("parse_commitment_payload_rejects")["output"] is None
    parsed = _by_name("parse_commitment_payload")
    assert parsed["output"] == [499_080, parsed["inputs"]["data"].split("|")[2]]
    set_payload = _by_name("device_set_payload")
    assert _by_name("parse_device_set_payload")["output"] == [812, 3, set_payload["inputs"]["root_hex"]]
    assert set_payload["inputs"]["root_hex"] == _by_name("device_set_root")["output"]
