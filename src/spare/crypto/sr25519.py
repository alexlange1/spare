"""sr25519 signatures for gateway headers and other hotkey-signed messages.

Backed by ``bittensor.keyfiles.Keypair`` (imported lazily, so modules that never sign stay fast to import).
sr25519 signatures are randomized: two signatures over the same message differ, so never hash, compare or
dedupe signature bytes; always :func:`verify`.
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

SR25519 = 1  # bittensor/substrate crypto_type for sr25519
SIG_HEX_LEN = 128
_SIG_HEX_RE = re.compile(r"^[0-9a-f]{128}$")


class Sr25519Error(ValueError):
    """Raised when a key cannot sign sr25519 (wrong crypto type, public-only key)."""


def _keypair_cls() -> Any:
    from bittensor.keyfiles import Keypair

    return Keypair


def sign(keypair: Any, message: bytes) -> str:
    """Sign ``message`` with an sr25519 ``bittensor`` Keypair. Returns 128 lower-case hex characters."""
    if getattr(keypair, "crypto_type", None) != SR25519:
        raise Sr25519Error("only sr25519 keypairs can sign Spare messages")
    try:
        sig = keypair.sign(message)
    except Exception as exc:  # the native keypair raises plain exceptions for public-only keys
        raise Sr25519Error("keypair cannot sign (public key only?)") from exc
    return bytes(sig).hex()


def verify(ss58: str, message: bytes, sig_hex: str) -> bool:
    """True if ``sig_hex`` is a valid sr25519 signature by ``ss58`` over ``message``.

    Never raises: a malformed address or signature returns False.
    """
    if not isinstance(sig_hex, str) or not _SIG_HEX_RE.match(sig_hex):
        return False
    try:
        public = _keypair_cls()(ss58_address=ss58, crypto_type=SR25519)
        return bool(public.verify(message, bytes.fromhex(sig_hex)))
    except Exception:  # invalid ss58, wrong key type: the native layer raises ValueError/TypeError
        logger.debug("sr25519 verify failed on malformed input", exc_info=True)
        return False
