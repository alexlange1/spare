"""Generate the golden vectors the Kotlin agent's JVM unit tests check byte for byte.

Every expected value is computed with the normative Python functions in :mod:`spare.protocol` and
:mod:`spare.crypto.canonical`, so the Kotlin preimage builders and canonical JSON writer are pinned to
them. Run from the repository root with the project venv::

    .venv/bin/python android/tools/gen_golden_vectors.py

The output is fully deterministic (seeded inputs, RFC 6979 deterministic ECDSA), so CI can regenerate it and
fail on any difference. The Kotlin tests verify the signatures; they never compare signature bytes, because
AndroidKeyStore signs with random nonces.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from spare.crypto.canonical import CanonicalError, dumps
from spare.protocol.attest import (
    SERIAL_ID_FLAGS,
    bundle_preimage,
    device_pub_from_spki,
    enroll_challenge,
    nonce_preimage,
    serial_challenge,
)
from spare.protocol.receipts import ReceiptBody, ReceiptKind, receipt_preimage

OUT = Path(__file__).resolve().parents[1] / "app" / "src" / "test" / "resources" / "golden_vectors.json"
SEED = 20261208
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

# Well-known Substrate development addresses (//Alice, //Bob, //Charlie): public, never funded on mainnet.
HOTKEYS = (
    "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
    "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
    "5FLSigC9HGRKVhB9FiEo4Y3koPsNmBmLJbpXg2mp1hXcS59Y",
)


def _key(label: str) -> ec.EllipticCurvePrivateKey:
    scalar = int.from_bytes(hashlib.sha256(label.encode()).digest(), "big") % (P256_ORDER - 1) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def _spki(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _hex32(rng: random.Random) -> str:
    return rng.randbytes(32).hex()


def _random_char(rng: random.Random) -> str:
    bucket = rng.randrange(7)
    if bucket == 0:
        return chr(rng.randrange(0x00, 0x20))  # control characters (escaped)
    if bucket == 1:
        return rng.choice('"\\/\x7f ')
    if bucket == 2:
        return chr(rng.randrange(0x80, 0x800))  # two-byte UTF-8
    if bucket == 3:
        return chr(rng.choice((0x2028, 0x2029, 0xFEFF, rng.randrange(0xE000, 0x10000))))  # above the surrogates
    if bucket == 4:
        return chr(rng.randrange(0x10000, 0x110000))  # astral (a surrogate pair in UTF-16)
    return chr(rng.randrange(0x20, 0x7F))


def _random_str(rng: random.Random, max_len: int = 8) -> str:
    return "".join(_random_char(rng) for _ in range(rng.randrange(max_len + 1)))


def _random_value(rng: random.Random, depth: int = 0) -> Any:
    kind = rng.randrange(8 if depth < 3 else 6)
    if kind == 0:
        return None
    if kind == 1:
        return rng.random() < 0.5
    if kind == 2:
        return rng.choice((0, -1, 1, 2**53 - 1, -(2**53 - 1), rng.randrange(-(2**53 - 1), 2**53)))
    if kind == 3:
        return rng.randrange(-1000, 1000)
    if kind in (4, 5):
        return _random_str(rng)
    if kind == 6:
        return [_random_value(rng, depth + 1) for _ in range(rng.randrange(4))]
    return {_random_str(rng, 4): _random_value(rng, depth + 1) for _ in range(rng.randrange(5))}


def _canonical_cases(rng: random.Random) -> list[dict[str, str]]:
    fixed: list[Any] = [
        {},
        [],
        "",
        {"b": 1, "a": [True, False, None], "c": {"z": "", "y": -0}},
        {"￿": 1, "\U0001f600": 2, "": 3, "a": 4},  # code point order differs from UTF-16 order
        {"é": "café € \U0001f600", "e": "\x00\x01\x1f\x7f\b\f\n\r\t\"\\/"},
        [2**53 - 1, -(2**53 - 1), 0],
        "  ﻿",
    ]
    values = fixed + [_random_value(rng) for _ in range(300)]
    cases = []
    for value in values:
        # The input is deliberately NOT canonical: insertion order, spaces, \\u escapes for non-ASCII.
        cases.append({"input": json.dumps(value, ensure_ascii=True), "canonical_hex": dumps(value).hex()})
    return cases


def _canonical_rejects() -> list[str]:
    rejects = ['{"a":1.5}', "[0.0]", f"[{2**53}]", f"[{-(2**53)}]", '{"x":[1e3]}']
    for text in rejects:
        try:
            dumps(json.loads(text))
        except CanonicalError:
            continue
        raise SystemExit(f"python accepted {text!r}; the reject vectors are wrong")
    return rejects


def _receipts(rng: random.Random) -> list[dict[str, Any]]:
    cases = []
    for i, kind in enumerate((ReceiptKind.START, ReceiptKind.TICK, ReceiptKind.TICK, ReceiptKind.END)):
        key = _key(f"spare/golden/receipt/{i}")
        spki = _spki(key)
        body = ReceiptBody(
            kind=kind,
            lease_id="ls_" + rng.randbytes(12).hex(),
            device_pub=device_pub_from_spki(spki),
            miner_hotkey=HOTKEYS[i % len(HOTKEYS)],
            seq=i,
            t_ms=1_765_000_000_000 + i * 60_000 + rng.randrange(1000),
            served_ms=i * 60_000 + rng.randrange(500),
            gateway_nonce=_hex32(rng),
        )
        preimage = receipt_preimage(body)
        sig = key.sign(preimage, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        cases.append({
            "body": body.model_dump(mode="json"),
            "canonical_hex": dumps(body).hex(),
            "preimage_hex": preimage.hex(),
            "spki_hex": spki.hex(),
            "sig_hex": sig.hex(),
        })
    return cases


def build() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - deterministic test vectors, not secrets
    spkis = [_spki(_key(f"spare/golden/kid/{i}")) for i in range(3)]
    return {
        "generator": "android/tools/gen_golden_vectors.py",
        "serial_id_flags": SERIAL_ID_FLAGS,
        "device_pub": [{"spki_hex": s.hex(), "device_pub": device_pub_from_spki(s)} for s in spkis],
        "enroll_challenge": [{"miner_hotkey": hk, "challenge_hex": enroll_challenge(hk).hex()} for hk in HOTKEYS],
        "serial_challenge": [
            {
                "anchor_block_hash_hex": anchor,
                "miner_hotkey": HOTKEYS[i],
                "identity_spki_hex": spkis[i].hex(),
                "challenge_hex": serial_challenge(anchor, HOTKEYS[i], spkis[i]).hex(),
            }
            for i, anchor in enumerate(_hex32(rng) for _ in range(3))
        ],
        "bundle_preimage": [
            {
                "anchor_block_hash_hex": anchor,
                "miner_hotkey": HOTKEYS[i],
                "serial_spki_hex": spkis[(i + 1) % 3].hex(),
                "preimage_hex": bundle_preimage(anchor, HOTKEYS[i], spkis[(i + 1) % 3]).hex(),
            }
            for i, anchor in enumerate(_hex32(rng) for _ in range(3))
        ],
        "nonce_preimage": [
            {
                "nonce_hex": nonce,
                "validator_hotkey": HOTKEYS[i],
                "device_pub": device_pub_from_spki(spkis[i]),
                "preimage_hex": nonce_preimage(nonce, HOTKEYS[i], device_pub_from_spki(spkis[i])).hex(),
            }
            for i, nonce in enumerate(_hex32(rng) for _ in range(3))
        ],
        "receipts": _receipts(rng),
        "canonical": _canonical_cases(rng),
        "canonical_rejects": _canonical_rejects(),
    }


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=True) + "\n", encoding="ascii")
    sys.stdout.write(f"wrote {OUT}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
