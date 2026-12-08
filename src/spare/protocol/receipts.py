"""Phone-signed session receipts (D7).

The phone's identity key ``K_id`` signs a start receipt, a tick every ``receipt_interval`` and an end
receipt for each lease. The signature covers ``canonical(body)``. ``served_ms`` is cumulative active
time since the lease started; the gateway bills ``min(metered_ms, served_ms of the end receipt)``.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import Field

from .common import B64, SS58, Hex64, LeaseId, WireModel


class ReceiptKind(str, Enum):
    START = "start"
    TICK = "tick"
    END = "end"


class ReceiptBody(WireModel):
    v: Literal[1] = 1
    kind: ReceiptKind
    lease_id: LeaseId
    device_pub: Hex64
    miner_hotkey: SS58
    seq: int = Field(ge=0, description="0 for start, then +1 per receipt")
    t_ms: int = Field(ge=0)
    served_ms: int = Field(ge=0)
    gateway_nonce: Hex64


class Receipt(WireModel):
    body: ReceiptBody
    sig: B64 = Field(description="K_id ECDSA-P256-SHA256 DER signature over canonical(body)")
