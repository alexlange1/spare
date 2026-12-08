"""The gateway's signed usage ledger (D4).

One :class:`LedgerLeaf` per ended lease (plus adjustment leaves for refunds and chargebacks). Leaves
of a period are sorted by ``lease_id`` and Merkle-rooted (RFC 6962). The :class:`PeriodHeader` chains
to the previous header hash and is signed by the gateway key; the owner hotkey commits
:func:`commitment_payload` on chain.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Literal

from pydantic import Field

from .common import SS58, Hex64, LeaseId, SigHex, WireModel

COMMITMENT_PREFIX = "sp1"
_COMMITMENT_RE = re.compile(r"^sp1\|(\d{1,12})\|([0-9a-f]{64})$")


class Rail(str, Enum):
    """How a renter paid."""

    FAKE = "fake"  # dev and demo credits only
    CARD = "card"
    GAMMA = "gamma"


class LeafKind(str, Enum):
    LEASE = "lease"
    ADJUSTMENT = "adjustment"


class LedgerLeaf(WireModel):
    v: Literal[1] = 1
    kind: LeafKind
    lease_id: LeaseId
    period: int = Field(ge=0)
    miner_hotkey: SS58
    device_pub: Hex64
    renter: Hex64 = Field(description="HMAC(pepper, renter_ref || iso_week) pseudonym")
    rail: Rail
    payment_ref: Hex64
    price_uusd_per_min: int = Field(ge=0)
    billed_ms: int = Field(ge=0)
    amount_uusd: int = Field(description="negative only for adjustment leaves")
    demand_class: str = Field(max_length=96)
    start_ms: int = Field(ge=0)
    end_ms: int = Field(ge=0)
    receipts_root: Hex64
    receipt_count: int = Field(ge=0)
    gateway_nonce: Hex64


class DemandStat(WireModel):
    served: int = Field(ge=0)
    unmet: int = Field(ge=0)


class BuybackRef(WireModel):
    kind: Literal["stake_burn"] = "stake_burn"
    block: int = Field(ge=0)
    extrinsic_index: int = Field(ge=0)
    amount_rao: int = Field(ge=0)


class PeriodHeader(WireModel):
    v: Literal[1] = 1
    netuid: int = Field(ge=0)
    period: int = Field(ge=0)
    period_ms: int = Field(gt=0)
    start_ms: int = Field(ge=0)
    end_ms: int = Field(ge=0)
    leaf_count: int = Field(ge=0)
    root: Hex64
    prev: Hex64 = Field(description="header hash of the previous period, 64 zeros for the first period")
    revenue_uusd: dict[str, int] = Field(default_factory=dict, description="by rail")
    demand: dict[str, DemandStat] = Field(default_factory=dict, description="by demand class")
    available_root: Hex64 = Field(description="Merkle root over sorted device_pubs rentable at period start")
    buybacks: list[BuybackRef] = Field(default_factory=list)
    gateway_key: SS58


class PeriodFile(WireModel):
    """What ``GET /v1/ledger/periods/{period}`` serves."""

    header: PeriodHeader
    header_hash: Hex64
    sig: SigHex = Field(description="gateway key sr25519 signature over the 32 header_hash bytes")
    leaves: list[LedgerLeaf]


def commitment_payload(period: int, header_hash_hex: str) -> str:
    """ASCII payload the owner hotkey commits on chain for a closed period."""
    return f"{COMMITMENT_PREFIX}|{period}|{header_hash_hex}"


def parse_commitment_payload(data: str) -> tuple[int, str] | None:
    """Return ``(period, header_hash_hex)`` or None if the payload is not a Spare ledger commitment."""
    m = _COMMITMENT_RE.match(data.strip())
    if not m:
        return None
    return int(m.group(1)), m.group(2)
