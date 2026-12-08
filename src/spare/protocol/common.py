"""Shared primitives for every Spare wire model.

All wire models are immutable pydantic models that reject unknown fields. Values that end up inside a
signed or hashed object must be integers (|x| <= 2**53 - 1), strings, booleans, lists or objects, never
floats, because signed objects are serialised with :func:`spare.crypto.canonical.dumps`.
"""

from __future__ import annotations

import base64
import binascii
import re
import secrets
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

PROTOCOL_VERSION = 1

# Money is integer micro-USD.
UUSD_PER_USD = 1_000_000
DEFAULT_PRICE_UUSD_PER_MIN = 30_000  # 3 cents a minute
RAO_PER_TAO = 1_000_000_000
MAX_SAFE_INT = 2**53 - 1  # largest integer every JSON implementation (JS, Kotlin) round-trips exactly

SafeInt = Annotated[int, Field(ge=-MAX_SAFE_INT, le=MAX_SAFE_INT)]
"""An integer inside +/-(2**53 - 1), the range canonical JSON accepts."""

HEX64_PATTERN = r"^[0-9a-f]{64}$"
LEASE_ID_PATTERN = r"^ls_[0-9a-f]{24}$"
ZERO_HASH = "0" * 64

Hex64 = Annotated[str, StringConstraints(pattern=HEX64_PATTERN)]
"""A 32-byte value as 64 lower-case hex characters (hashes, device_pub, nonces). Never ``0x``-prefixed."""

LeaseId = Annotated[str, StringConstraints(pattern=LEASE_ID_PATTERN)]
"""A lease handle: ``ls_`` followed by 24 lower-case hex characters."""

SS58 = Annotated[str, StringConstraints(min_length=46, max_length=50, pattern=r"^[1-9A-HJ-NP-Za-km-z]+$")]
"""An SS58 address (Bittensor hotkeys and coldkeys use prefix 42, 48 characters)."""

CountryCode = Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")]
"""ISO 3166-1 alpha-2 country code, upper case."""

Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=64)]
"""Lower-case slug, e.g. ``pixel-8a``."""


def _decode_b64(value: str) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("not valid base64") from exc
    if not decoded:
        raise ValueError("base64 value must not be empty")
    return decoded


def _check_b64(value: str) -> str:
    _decode_b64(value)
    return value


B64 = Annotated[str, StringConstraints(min_length=4, max_length=8_000_000), AfterValidator(_check_b64)]
"""Standard base64 with padding, non-empty, strictly validated."""

MAX_CERT_BYTES = 16 * 1024
"""Largest DER certificate accepted in an attestation chain (real ones are 0.5 to 1.5 KiB)."""


def _check_cert_b64(value: str) -> str:
    if len(_decode_b64(value)) > MAX_CERT_BYTES:
        raise ValueError(f"certificate larger than {MAX_CERT_BYTES} bytes")
    return value


CertB64 = Annotated[str, StringConstraints(min_length=4, max_length=4 * ((MAX_CERT_BYTES + 2) // 3)),
                    AfterValidator(_check_cert_b64)]
"""One DER certificate of an attestation chain in base64 (at most :data:`MAX_CERT_BYTES` decoded)."""

SigHex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{128}$")]
"""A 64-byte sr25519 or ed25519 signature as 128 lower-case hex characters."""


class WireModel(BaseModel):
    """Base class for every Spare wire model: immutable and strict about unknown fields."""

    model_config = ConfigDict(frozen=True, extra="forbid", use_enum_values=False)


def new_lease_id() -> str:
    """Return a fresh random lease handle."""
    return "ls_" + secrets.token_hex(12)


def new_nonce_hex() -> str:
    """Return 32 random bytes as 64 lower-case hex characters."""
    return secrets.token_hex(32)


_SLUG_STRIP = re.compile(r"[^a-z0-9]+")


def slugify(text: str) -> str:
    """Turn a model name such as ``Pixel 8a`` into ``pixel-8a``."""
    slug = _SLUG_STRIP.sub("-", text.lower()).strip("-")
    return slug[:64] or "unknown"


def demand_class(model_slug: str) -> str:
    """The demand class used by demand weights (v1: the attested model slug only; country is unverified)."""
    return model_slug


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)
