"""Shared primitives for every Spare wire model.

All wire models are immutable pydantic models that reject unknown fields. Values that end up inside a
signed or hashed object must be integers, strings, booleans, lists or objects (never floats), because
signed objects are serialised with :func:`spare.crypto.canonical.dumps`.
"""

from __future__ import annotations

import re
import secrets
from typing import Annotated

from pydantic import BaseModel, ConfigDict, StringConstraints

PROTOCOL_VERSION = 1

# Money is integer micro-USD.
UUSD_PER_USD = 1_000_000
DEFAULT_PRICE_UUSD_PER_MIN = 30_000  # 3 cents a minute
RAO_PER_TAO = 1_000_000_000

HEX64_PATTERN = r"^[0-9a-f]{64}$"
LEASE_ID_PATTERN = r"^ls_[0-9a-f]{24}$"
ZERO_HASH = "0" * 64

Hex64 = Annotated[str, StringConstraints(pattern=HEX64_PATTERN)]
"""A 32-byte value as 64 lower-case hex characters (hashes, device_pub, nonces)."""

LeaseId = Annotated[str, StringConstraints(pattern=LEASE_ID_PATTERN)]
"""A lease handle: ``ls_`` followed by 24 lower-case hex characters."""

SS58 = Annotated[str, StringConstraints(min_length=46, max_length=50, pattern=r"^[1-9A-HJ-NP-Za-km-z]+$")]
"""An SS58 address (Bittensor hotkeys and coldkeys use prefix 42, 48 characters)."""

CountryCode = Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")]
"""ISO 3166-1 alpha-2 country code, upper case."""

Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=64)]
"""Lower-case slug, e.g. ``pixel-8a``."""

B64 = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9+/]*={0,2}$")]
"""Standard base64 (with padding)."""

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


def demand_class(model_slug: str, country: str) -> str:
    """The demand class used by pricing, demand weights and stats: ``<model_slug>|<country>``."""
    return f"{model_slug}|{country}"
