"""ECDSA P-256 / SHA-256 helpers for phone keys (``K_id``, ``K_ser``).

Public keys travel as DER SubjectPublicKeyInfo (SPKI), signatures as DER ``ECDSA-Sig-Value`` exactly as
AndroidKeyStore produces them. :func:`verify` never raises on bad input. :func:`sign` and the key
constructors exist for the simulated agent and for tests; real phones sign in hardware.
"""

from __future__ import annotations

import hashlib
import logging

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

logger = logging.getLogger(__name__)

# Order of the P-256 group (FIPS 186-4, D.1.2.3).
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


class P256Error(ValueError):
    """Raised when bytes are not a P-256 public key in SPKI DER."""


def load_spki(spki_der: bytes) -> ec.EllipticCurvePublicKey:
    """Parse an SPKI DER blob that must hold an EC P-256 public key."""
    try:
        key = serialization.load_der_public_key(spki_der)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise P256Error("not a DER SubjectPublicKeyInfo") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise P256Error("SPKI does not hold an EC P-256 key")
    return key


def spki_der_of(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """DER SubjectPublicKeyInfo of a public key (the bytes ``device_pub`` and challenges hash)."""
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def verify(public_key: bytes | ec.EllipticCurvePublicKey, message: bytes, der_sig: bytes) -> bool:
    """True if ``der_sig`` is a valid ECDSA-P256-SHA256 DER signature over ``message``.

    ``public_key`` is SPKI DER bytes or an already loaded key. Never raises.
    """
    try:
        key = load_spki(public_key) if isinstance(public_key, (bytes, bytearray)) else public_key
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            return False
        key.verify(bytes(der_sig), message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, P256Error, ValueError, TypeError):
        return False
    return True


def sign(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    """ECDSA-P256-SHA256 DER signature (randomized), as the simulated agent's ``K_id`` produces it."""
    if not isinstance(private_key.curve, ec.SECP256R1):
        raise P256Error("only P-256 keys sign Spare messages")
    return private_key.sign(message, ec.ECDSA(hashes.SHA256()))


def generate_private_key() -> ec.EllipticCurvePrivateKey:
    """Fresh random P-256 private key."""
    return ec.generate_private_key(ec.SECP256R1())


def derive_private_key(seed: bytes) -> ec.EllipticCurvePrivateKey:
    """Deterministic P-256 private key from ``seed`` (simulated phones and test vectors only).

    The scalar is ``SHA256(seed) mod (n - 1) + 1``, which is always a valid non-zero scalar.
    """
    scalar = int.from_bytes(hashlib.sha256(seed).digest(), "big") % (P256_ORDER - 1) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())
