"""The gateway's signed usage ledger (D4, D7).

Encoding rules (validators must reproduce roots byte for byte):

* ``leaf.period = end_ms // period_ms`` (gateway clock) for lease leaves; adjustments carry the period in
  which they were created and point at the corrected lease with ``ref_period``.
* Leaves of a period are ordered by :func:`leaf_sort_key` and Merkle-rooted (RFC 6962) over
  ``canonical(leaf)``.
* ``receipts_root`` = RFC 6962 root over ``canonical(Receipt)`` in seq order.
* ``available_root`` and ``candidates_root`` = RFC 6962 roots over ASCII strings, sorted:
  ``device_pub`` for available sets, ``device_pub|idle_since_ms`` for allocation candidates.
* Every period gets a header, also when it has no leaves (root of the empty tree = SHA256("")).
* ``revenue_uusd[rail]`` equals the sum of that period's leaf amounts on that rail (net of adjustments);
  validators report a mismatch as BAD_HEADER.
* Renter pseudonyms use the ISO 8601 week (``YYYY-Www``, UTC) of the leaf's ``end_ms``.
* ``header_hash = SHA256(canonical(header))``; the gateway key signs
  ``b"spare/header/v1" + header_hash_bytes`` (sr25519).
* The owner hotkey commits :func:`commitment_payload` for the latest closed period. A period is GOOD only
  if a commitment covering it (directly, or through a later header's ``prev`` chain) lands in a block
  whose chain timestamp is <= ``period_end_ms + commit_deadline_ms``. Two different hashes for one
  period are gateway fraud.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Literal

from pydantic import Field, model_validator

from .common import SS58, CountryCode, Hex64, LeaseId, SigHex, Slug, WireModel

COMMITMENT_PREFIX = "sp1"
TAG_HEADER = b"spare/header/v1"
_COMMITMENT_RE = re.compile(r"^sp1\|(\d{1,12})\|([0-9a-f]{64})$")


class Rail(str, Enum):
    """How a renter paid."""

    FAKE = "fake"  # dev and demo credits only; refused off dev networks
    CARD = "card"
    GAMMA = "gamma"


class LeafKind(str, Enum):
    LEASE = "lease"
    ADJUSTMENT = "adjustment"


class AllocMode(str, Enum):
    DEVICE = "device"  # renter named an exact device_pub
    FILTER = "filter"  # gateway chose by the published allocation rule


class LedgerLeaf(WireModel):
    v: Literal[1] = 1
    kind: LeafKind
    lease_id: LeaseId
    adj_seq: int = Field(default=0, ge=0, description="0 for lease leaves, 1.. for adjustments of that lease")
    ref_period: int | None = Field(default=None, ge=0, description="adjustments: period of the corrected leaf")
    period: int = Field(ge=0)
    miner_hotkey: SS58
    device_pub: Hex64
    renter: Hex64 = Field(description="HMAC-SHA256(pepper, renter_ref || iso_week) pseudonym")
    rail: Rail
    payment_ref: Hex64 = Field(description="HMAC-SHA256(pepper, rail || ':' || rail_ref), never a plain hash")
    price_uusd_per_min: int = Field(ge=0)
    billed_ms: int = Field(ge=0, le=24 * 3600 * 1000)
    amount_uusd: int = Field(description="lease: >= 0; adjustment: <= 0")
    demand_class: str = Field(max_length=96)
    start_ms: int = Field(ge=0)
    end_ms: int = Field(ge=0)
    receipts_root: Hex64
    receipt_count: int = Field(ge=0)
    gateway_nonce: Hex64
    # Allocation audit (validators recompute the published allocation rule on samples).
    alloc: AllocMode
    filter_model: Slug | None = None
    filter_country: CountryCode | None = None
    filter_android_min: int | None = None
    candidate_count: int = Field(ge=0)
    candidates_root: Hex64

    @model_validator(mode="after")
    def _consistent(self) -> LedgerLeaf:
        if self.kind is LeafKind.LEASE:
            if self.adj_seq != 0 or self.ref_period is not None:
                raise ValueError("lease leaves have adj_seq 0 and no ref_period")
            if self.amount_uusd < 0:
                raise ValueError("lease amount must be >= 0")
            if self.end_ms < self.start_ms:
                raise ValueError("end_ms before start_ms")
            if self.billed_ms > self.end_ms - self.start_ms:
                raise ValueError("billed_ms exceeds lease duration")
            if self.amount_uusd != self.billed_ms * self.price_uusd_per_min // 60_000:
                raise ValueError("amount_uusd must equal billed_ms * price // 60000")
        else:
            if self.adj_seq < 1 or self.ref_period is None:
                raise ValueError("adjustments need adj_seq >= 1 and ref_period")
            if self.ref_period > self.period:
                raise ValueError("an adjustment cannot correct a later period")
            if self.amount_uusd > 0 or self.billed_ms != 0 or self.receipt_count != 0:
                raise ValueError("adjustments carry a non-positive amount and no billed time or receipts")
        return self


def leaf_sort_key(leaf: LedgerLeaf) -> tuple[str, int, int]:
    """Total order of leaves inside a period."""
    return (leaf.lease_id, 0 if leaf.kind is LeafKind.LEASE else 1, leaf.adj_seq)


class DemandStat(WireModel):
    """Distinct renter pseudonyms per demand class in one period. An unmet request counts only if the
    renter had the full reservation available, and each renter counts at most once per class per period."""

    served_renters: int = Field(ge=0)
    unmet_renters: int = Field(ge=0)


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
    prev: Hex64 = Field(description="hash of the previous period's header, 64 zeros for the first period")
    revenue_uusd: dict[str, int] = Field(default_factory=dict, description="by rail")
    demand: dict[str, DemandStat] = Field(default_factory=dict, description="by demand class, this period")
    demand_window: dict[str, DemandStat] = Field(
        default_factory=dict,
        description="by demand class, distinct renters over the demand window ending with this period",
    )
    available_root: Hex64 = Field(description="root over sorted device_pubs rentable at period start")
    available_count: int = Field(ge=0)
    buybacks: list[BuybackRef] = Field(default_factory=list)
    gamma_spent_cum: int = Field(default=0, ge=0, description="gamma units spent at the service hotkey, cumulative")
    gamma_block: int = Field(default=0, ge=0, description="finalized block at which gamma_spent_cum was read")
    gateway_key: SS58


class PeriodFile(WireModel):
    """What ``GET /v1/ledger/periods/{period}`` serves."""

    header: PeriodHeader
    header_hash: Hex64
    sig: SigHex = Field(description="gateway key sr25519 signature over header_sig_preimage(header_hash)")
    leaves: list[LedgerLeaf]
    commit_block: int | None = Field(default=None, description="advisory: block of the commitment covering it")


def header_sig_preimage(header_hash_hex: str) -> bytes:
    return TAG_HEADER + bytes.fromhex(header_hash_hex)


def commitment_payload(period: int, header_hash_hex: str) -> str:
    """ASCII payload the owner hotkey commits on chain for the latest closed period."""
    return f"{COMMITMENT_PREFIX}|{period}|{header_hash_hex}"


def parse_commitment_payload(data: str) -> tuple[int, str] | None:
    """Return ``(period, header_hash_hex)`` or None if the payload is not a Spare ledger commitment."""
    m = _COMMITMENT_RE.match(data.strip())
    if not m:
        return None
    return int(m.group(1)), m.group(2)
