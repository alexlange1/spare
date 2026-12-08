"""sr25519 (hotkey) and ECDSA P-256 (phone key) helpers."""

from __future__ import annotations

import pytest
from bittensor.keyfiles import Keypair
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from hypothesis import given, settings
from hypothesis import strategies as st

from spare.crypto import p256, sr25519

ALICE = Keypair.create_from_uri("//Alice")
BOB = Keypair.create_from_uri("//Bob")


# ---- sr25519 -------------------------------------------------------------------------------------


def test_sr25519_sign_and_verify() -> None:
    sig = sr25519.sign(ALICE, b"spare")
    assert len(sig) == sr25519.SIG_HEX_LEN and sig == sig.lower()
    assert sr25519.verify(ALICE.ss58_address, b"spare", sig)


def test_sr25519_signatures_are_randomized_but_all_verify() -> None:
    a, b = sr25519.sign(ALICE, b"m"), sr25519.sign(ALICE, b"m")
    assert a != b
    assert sr25519.verify(ALICE.ss58_address, b"m", a) and sr25519.verify(ALICE.ss58_address, b"m", b)


def test_sr25519_rejects_wrong_message_or_key() -> None:
    sig = sr25519.sign(ALICE, b"m")
    assert not sr25519.verify(ALICE.ss58_address, b"n", sig)
    assert not sr25519.verify(BOB.ss58_address, b"m", sig)


@pytest.mark.parametrize(
    ("ss58", "sig"),
    [
        ("not-an-address", "00" * 64),
        ("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQZ", "00" * 64),  # bad checksum
        ("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", "00" * 63),
        ("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", "0x" + "00" * 63),
        ("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", "AA" * 64),
        ("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", "zz" * 64),
        ("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY", "00" * 64),
    ],
)
def test_sr25519_malformed_inputs_return_false(ss58: str, sig: str) -> None:
    assert sr25519.verify(ss58, b"m", sig) is False


def test_sr25519_verify_rejects_non_string_signature() -> None:
    assert sr25519.verify(ALICE.ss58_address, b"m", bytes(64)) is False  # type: ignore[arg-type]


def test_sr25519_refuses_ed25519_and_public_only_keys() -> None:
    with pytest.raises(sr25519.Sr25519Error):
        sr25519.sign(Keypair.create_from_uri("//Alice", crypto_type=0), b"m")
    with pytest.raises(sr25519.Sr25519Error):
        sr25519.sign(Keypair(ss58_address=ALICE.ss58_address), b"m")


@settings(max_examples=25, deadline=None)
@given(st.binary(max_size=256))
def test_property_sr25519_roundtrip(message: bytes) -> None:
    assert sr25519.verify(BOB.ss58_address, message, sr25519.sign(BOB, message))


# ---- P-256 ---------------------------------------------------------------------------------------


KEY = p256.derive_private_key(b"phone")
SPKI = p256.spki_der_of(KEY.public_key())


def test_p256_sign_verify_with_spki_and_loaded_key() -> None:
    sig = p256.sign(KEY, b"receipt")
    assert p256.verify(SPKI, b"receipt", sig)
    assert p256.verify(p256.load_spki(SPKI), b"receipt", sig)
    assert not p256.verify(SPKI, b"receipt!", sig)


def test_p256_spki_shape() -> None:
    assert len(SPKI) == 91  # SEQUENCE { algorithm, BIT STRING 04||X||Y } for P-256
    assert p256.spki_der_of(p256.load_spki(SPKI)) == SPKI


def test_p256_derivation_is_deterministic() -> None:
    assert p256.spki_der_of(p256.derive_private_key(b"phone").public_key()) == SPKI
    assert p256.spki_der_of(p256.derive_private_key(b"other").public_key()) != SPKI
    assert p256.spki_der_of(p256.generate_private_key().public_key()) != SPKI


@pytest.mark.parametrize(
    "blob",
    [
        b"",
        b"\x30\x00",
        b"not der at all",
        p256.spki_der_of(ec.generate_private_key(ec.SECP384R1()).public_key()),
        ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    ],
)
def test_p256_load_rejects_non_p256(blob: bytes) -> None:
    with pytest.raises(p256.P256Error):
        p256.load_spki(blob)
    assert p256.verify(blob, b"m", p256.sign(KEY, b"m")) is False


@pytest.mark.parametrize("sig", [b"", b"\x30\x00", b"\x00" * 72, b"garbage"])
def test_p256_garbage_signature_returns_false(sig: bytes) -> None:
    assert p256.verify(SPKI, b"m", sig) is False


def test_p256_verify_rejects_other_curve_key_object() -> None:
    p384 = ec.generate_private_key(ec.SECP384R1())
    sig = p384.sign(b"m", ec.ECDSA(hashes.SHA256()))
    assert p256.verify(p384.public_key(), b"m", sig) is False


def test_p256_sign_refuses_other_curves() -> None:
    with pytest.raises(p256.P256Error):
        p256.sign(ec.generate_private_key(ec.SECP384R1()), b"m")


@settings(max_examples=25, deadline=None)
@given(st.binary(max_size=256), st.binary(min_size=1, max_size=32))
def test_property_p256_roundtrip(message: bytes, seed: bytes) -> None:
    key = p256.derive_private_key(seed)
    spki = p256.spki_der_of(key.public_key())
    assert p256.verify(spki, message, p256.sign(key, message))
    assert not p256.verify(spki, message + b"x", p256.sign(key, message))
