"""The owner's trust statement, served at the gateway's ``GET /v1/trust`` (docs/ARCHITECTURE.md §5, §7).

Message: ``spare-trust:gateway_key:<ss58>:buyback:<ss58>:<rev>``, signed (sr25519 over the UTF-8 bytes) by the
subnet owner COLDKEY, which validators read from the chain. It names the gateway signing key (it signs the ledger
period headers) and the buyback coldkey (only its ``StakeBurn`` counts as card buyback). A gateway without a
buyback coldkey leaves that part empty.

Validators trust only ``message`` and ``signature``, after checking the signature against the owner coldkey on
chain; the other :class:`TrustInfo` fields are conveniences. ``owner_hotkey`` is the btauth receiver of the
gateway's hub and relay: the gateway holds no hotkey of its own.
"""

from __future__ import annotations

import re

from pydantic import Field

from .common import SS58, SigHex, WireModel

TRUST_PREFIX = "spare-trust"
_SS58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{46,50}$")
_REVISION_RE = re.compile(r"^\d{1,12}$")


class TrustInfo(WireModel):
    """What ``GET /v1/trust`` serves."""

    gateway_key: SS58 = Field(description="the gateway signing key (signs ledger period headers)")
    buyback_coldkey: SS58 | None = Field(description="the coldkey whose StakeBurn counts as card buyback")
    owner_hotkey: SS58 = Field(description="the owner hotkey: btauth receiver of the hub and the relay")
    owner_coldkey: SS58 | None = Field(default=None, description="the signer, when the gateway knows it")
    revision: int = Field(ge=0)
    message: str = Field(description="spare-trust:gateway_key:<ss58>:buyback:<ss58>:<rev>")
    signature: SigHex = Field(description="sr25519 signature of the owner coldkey over the message (UTF-8)")


def trust_message(gateway_key: str, buyback_coldkey: str, revision: int) -> str:
    """The text the owner coldkey signs (``buyback_coldkey`` may be empty)."""
    return f"{TRUST_PREFIX}:gateway_key:{gateway_key}:buyback:{buyback_coldkey}:{revision}"


def parse_trust_message(message: str) -> tuple[str, str, int] | None:
    """``(gateway_key, buyback_coldkey, revision)``, or None if the text is not a well-formed trust message.

    The buyback coldkey is ``""`` when the message names none.
    """
    parts = message.split(":")
    if len(parts) != 6 or parts[0] != TRUST_PREFIX or parts[1] != "gateway_key" or parts[3] != "buyback":
        return None
    gateway_key, buyback, revision = parts[2], parts[4], parts[5]
    if not _SS58_RE.match(gateway_key) or (buyback and not _SS58_RE.match(buyback)):
        return None
    if not _REVISION_RE.match(revision):
        return None
    return gateway_key, buyback, int(revision)


__all__ = ["TRUST_PREFIX", "TrustInfo", "parse_trust_message", "trust_message"]
