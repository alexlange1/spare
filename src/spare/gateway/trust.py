"""``GET /v1/trust``: the owner's signed statement naming the gateway signing key and the buyback coldkey.

Message: ``spare-trust:gateway_key:<ss58>:buyback:<ss58>:<rev>`` signed (sr25519) by the subnet owner COLDKEY,
which validators read from the chain (``SubnetOwner``). On dev networks the gateway signs it with the dev owner
coldkey (for a dev URI the owner bundle's coldkey); elsewhere the owner signs offline and the gateway loads
``{"message": ..., "signature": ...}`` from a file and refuses a message that names other keys.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from pydantic import Field

from ..config import Settings
from ..crypto import sr25519
from ..protocol.common import SS58, WireModel
from .keys import GatewayConfigError, GatewayKeys

log = logging.getLogger(__name__)

TRUST_PREFIX = "spare-trust"
DEFAULT_REVISION = 1


class TrustInfo(WireModel):
    """What ``GET /v1/trust`` serves."""

    gateway_key: SS58
    buyback_coldkey: SS58 | None
    owner_hotkey: SS58
    owner_coldkey: SS58 | None = Field(default=None, description="the signer, when the gateway knows it")
    revision: int = Field(ge=0)
    message: str
    signature: str = Field(pattern=r"^[0-9a-f]{128}$")


def trust_message(gateway_key: str, buyback_coldkey: str, revision: int) -> str:
    return f"{TRUST_PREFIX}:gateway_key:{gateway_key}:buyback:{buyback_coldkey}:{revision}"


def parse_trust_message(message: str) -> tuple[str, str, int] | None:
    """``(gateway_key, buyback_coldkey, revision)`` or None if the text is not a trust message."""
    parts = message.split(":")
    if len(parts) != 6 or parts[0] != TRUST_PREFIX or parts[1] != "gateway_key" or parts[3] != "buyback":
        return None
    try:
        return parts[2], parts[4], int(parts[5])
    except ValueError:
        return None


def build_trust(settings: Settings, keys: GatewayKeys, trust_file: Path | None, *,
                revision: int = DEFAULT_REVISION) -> TrustInfo:
    """The trust statement for this gateway.

    Raises:
        GatewayConfigError: off dev networks without a trust file, or a file naming other keys.
    """
    buyback = keys.buyback_coldkey or settings.buyback_coldkey or ""
    if settings.is_dev_network and trust_file is None:
        signer = keys.owner.coldkey
        if signer is None:
            raise GatewayConfigError("no owner coldkey to sign the dev trust message")
        message = trust_message(keys.gateway_key, buyback, revision)
        return TrustInfo(gateway_key=keys.gateway_key, buyback_coldkey=buyback or None,
                         owner_hotkey=keys.owner_hotkey, owner_coldkey=keys.owner.coldkey_ss58, revision=revision,
                         message=message, signature=sr25519.sign(signer, message.encode("utf-8")))
    if trust_file is None:
        raise GatewayConfigError("a trust file (owner-signed message and signature) is required off dev networks")
    raw = json.loads(Path(trust_file).read_text())
    message, signature = str(raw["message"]), str(raw["signature"]).lower().removeprefix("0x")
    parsed = parse_trust_message(message)
    if parsed is None or parsed[0] != keys.gateway_key or (buyback and parsed[1] != buyback):
        raise GatewayConfigError("the trust file names another gateway key or buyback coldkey")
    owner_coldkey = raw.get("owner_coldkey")
    if owner_coldkey and not sr25519.verify(owner_coldkey, message.encode("utf-8"), signature):
        raise GatewayConfigError("the trust signature does not verify for the named owner coldkey")
    return TrustInfo(gateway_key=keys.gateway_key, buyback_coldkey=parsed[1] or None,
                     owner_hotkey=keys.owner_hotkey, owner_coldkey=owner_coldkey or None, revision=parsed[2],
                     message=message, signature=signature)
