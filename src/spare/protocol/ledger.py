"""The gateway's signed usage ledger (D4, D7).

Encoding rules (validators must reproduce roots byte for byte):

* ``leaf.period = end_ms // period_ms`` (gateway clock) for lease leaves; adjustments carry the period in
  which they were created and point at the corrected lease with ``ref_period``. Adjustments (refunds) exist only on
  the card rail: one on any other rail makes its period ``BAD_LEAF``, so gamma revenue is never negative.
* Leaves of a period are ordered by :func:`leaf_sort_key` and Merkle-rooted (RFC 6962) over
  ``canonical(leaf)``.
* ``receipts_root`` = RFC 6962 root over ``canonical(Receipt)`` in seq order.
* ``available_root`` and ``candidates_root`` = RFC 6962 roots over ASCII strings, sorted:
  ``device_pub|admitted_ms|leases|failures`` for available sets (:class:`AvailableEntry`),
  ``device_pub|idle_since_ms`` for allocation candidates.
* Availability measures time: ``up_ms`` is how long the gateway's ledger ticker ran in the period (each tick
  credits at most two tick intervals, so downtime is never credited), and an available-set entry's
  ``admitted_ms`` how long of that the phone was admitted (verified, connected and proven alive, idle or leased).
  Its ``leases`` counts the leases on the phone that ended in the period and failed or billed at least one receipt
  interval (a free lease released at once counts nowhere), ``failures`` those that ended ``provisioning_failed``,
  ``host_error`` or ``device_lost``. A phone with neither admitted time nor leases has no entry
  (:func:`available_problems`).
* Every period gets a header, also when it has no leaves (root of the empty tree = SHA256("")).
* ``revenue_uusd[rail]`` equals the sum of that period's leaf amounts on that rail (net of adjustments);
  validators report a mismatch as BAD_HEADER.
* Every buyback burns for one miner: :class:`BuybackRef` names the miner hotkey of its ``AddStakeBurn`` and the
  periods whose card revenue it burns. Card usage is scored :func:`card_usage_delay` periods behind the scoring
  window, so every card leaf is scored only once the burn that covers it is listed.
* Gamma: ``gamma_spent_cum_uusd`` is what the renter hotkeys linked to the gateway have spent at its service hotkey
  so far (read at the finalized ``gamma_block``, 10^3 gamma units per uusd, rounded down), and
  ``gamma_revenue_cum_uusd`` the net gamma revenue of every period up to this one (the previous header's value plus
  this period's ``revenue_uusd["gamma"]``). Validators check that it chains, that it never exceeds the spend, and
  the spend against the chain.
* Every integer stays within +/-(2**53 - 1) (:data:`~spare.protocol.common.MAX_SAFE_INT`), so canonical JSON can
  always encode a header.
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
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from typing import Literal

from pydantic import Field, model_validator

from .common import MAX_SAFE_INT, SS58, CountryCode, Hex64, LeaseId, SafeInt, SigHex, Slug, WireModel

COMMITMENT_PREFIX = "sp1"
TAG_HEADER = b"spare/header/v1"
_COMMITMENT_RE = re.compile(r"^sp1\|(\d{1,12})\|([0-9a-f]{64})$")
_AVAILABLE_ENTRY_RE = re.compile(r"([0-9a-f]{64})\|(0|[1-9][0-9]{0,14})\|(0|[1-9][0-9]{0,8})\|(0|[1-9][0-9]{0,8})")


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
    adj_seq: int = Field(default=0, ge=0, le=MAX_SAFE_INT,
                         description="0 for lease leaves, 1.. for adjustments of that lease")
    ref_period: int | None = Field(default=None, ge=0, le=MAX_SAFE_INT,
                                   description="adjustments: period of the corrected leaf")
    period: int = Field(ge=0, le=MAX_SAFE_INT)
    miner_hotkey: SS58
    device_pub: Hex64
    renter: Hex64 = Field(description="HMAC-SHA256(pepper, renter_ref || iso_week) pseudonym")
    rail: Rail
    payment_ref: Hex64 = Field(description="HMAC-SHA256(pepper, rail || ':' || rail_ref), never a plain hash")
    price_uusd_per_min: int = Field(ge=0, le=MAX_SAFE_INT)
    billed_ms: int = Field(ge=0, le=24 * 3600 * 1000)
    amount_uusd: SafeInt = Field(description="lease: >= 0; adjustment: <= 0")
    demand_class: str = Field(max_length=96)
    start_ms: int = Field(ge=0, le=MAX_SAFE_INT)
    end_ms: int = Field(ge=0, le=MAX_SAFE_INT)
    receipts_root: Hex64
    receipt_count: int = Field(ge=0, le=MAX_SAFE_INT)
    gateway_nonce: Hex64
    # Allocation audit (validators recompute the published allocation rule on samples).
    alloc: AllocMode
    filter_model: Slug | None = None
    filter_country: CountryCode | None = None
    filter_android_min: int | None = Field(default=None, ge=0, le=MAX_SAFE_INT)
    candidate_count: int = Field(ge=0, le=MAX_SAFE_INT)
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
    """Distinct renter pseudonyms per demand class in one period. Only requests by filter count (never one for a
    named ``device_pub``): served once the lease became active, unmet when the renter asked for a model, could
    pay the full reservation and no phone of that model was free. Each renter counts at most once per class per
    period."""

    served_renters: int = Field(ge=0, le=MAX_SAFE_INT)
    unmet_renters: int = Field(ge=0, le=MAX_SAFE_INT)


class BuybackRef(WireModel):
    """One ``AddStakeBurn`` by the buyback coldkey, recorded in this period. Each burn is for one miner: ``hotkey`` is
    the miner hotkey it names, and ``first_period``..``last_period`` are the ledger periods whose card revenue of that
    miner it burns (periods carried over from earlier runs included), so validators score each card leaf by the burn
    that covers its period."""

    kind: Literal["stake_burn"] = "stake_burn"
    block: int = Field(ge=0, le=MAX_SAFE_INT)
    extrinsic_index: int = Field(ge=0, le=MAX_SAFE_INT)
    hotkey: SS58
    amount_rao: int = Field(ge=0, le=MAX_SAFE_INT)
    first_period: int = Field(ge=0, le=MAX_SAFE_INT, description="first ledger period whose revenue the burn covers")
    last_period: int = Field(ge=0, le=MAX_SAFE_INT, description="last ledger period whose revenue the burn covers")

    @model_validator(mode="after")
    def _range(self) -> BuybackRef:
        if self.first_period > self.last_period:
            raise ValueError("first_period is after last_period")
        return self


def card_usage_delay(buyback_interval_periods: int, settlement_periods: int) -> int:
    """``D``: the periods by which card usage lags the scoring window (lead decision N.5). A card leaf of period ``p``
    counts in the windows whose card periods ``[first - D, last - D]`` hold it, so the burn of the buyback run that
    covers ``p`` (planned when the run's last period closes, at most ``buyback_interval_periods - 1`` periods after
    ``p``) is on chain and listed in a settled header before the first of them."""
    return buyback_interval_periods + settlement_periods + 1


def card_burn_span(buyback_interval_periods: int, settlement_periods: int, window_periods: int) -> int:
    """The most ledger periods one burn covers: the gateway burns revenue it carried over (below the chain's minimum
    burn) before it would leave the card window, so a burn covers at most its own run and the revenue carried from the
    run before it that the card window still holds. Validators count a burn for at most this many periods up to its
    ``last_period``."""
    return buyback_interval_periods + settlement_periods + window_periods


@dataclass(frozen=True)
class AvailableEntry:
    """One phone in a period's available set (see the module docstring), rooted as
    ``device_pub|admitted_ms|leases|failures``."""

    device_pub: str
    admitted_ms: int
    leases: int = 0
    failures: int = 0

    @property
    def entry(self) -> str:
        """The ASCII string rooted in ``available_root``."""
        return f"{self.device_pub}|{self.admitted_ms}|{self.leases}|{self.failures}"

    @classmethod
    def parse(cls, text: str) -> AvailableEntry:
        """Parse a served entry (lower-case hex, canonical decimal numbers). Raises ValueError."""
        match = _AVAILABLE_ENTRY_RE.fullmatch(text)
        if match is None:
            raise ValueError("not an available-set entry")
        return cls(match.group(1), int(match.group(2)), int(match.group(3)), int(match.group(4)))


def available_problems(entries: Iterable[AvailableEntry], up_ms: int) -> list[str]:
    """Why ``entries`` cannot be the available set of a period whose header says ``up_ms`` (empty if they can):
    well-formed entries, one per ``device_pub``, ``admitted_ms <= up_ms``, ``failures <= leases``, and no entry
    without admitted time or leases."""
    problems: list[str] = []
    seen: set[str] = set()
    for item in entries:
        name = item.device_pub[:16]
        if _AVAILABLE_ENTRY_RE.fullmatch(item.entry) is None:
            problems.append(f"malformed entry for {name}")
        if item.device_pub in seen:
            problems.append(f"two entries for {name}")
        seen.add(item.device_pub)
        if item.admitted_ms > up_ms:
            problems.append(f"{name} admitted longer than the gateway ran")
        if item.failures > item.leases:
            problems.append(f"{name} has more failures than leases")
        if item.admitted_ms == 0 and item.leases == 0:
            problems.append(f"{name} has an empty entry")
    return problems


class PeriodHeader(WireModel):
    v: Literal[1] = 1
    netuid: int = Field(ge=0, le=MAX_SAFE_INT)
    period: int = Field(ge=0, le=MAX_SAFE_INT)
    period_ms: int = Field(gt=0, le=MAX_SAFE_INT)
    start_ms: int = Field(ge=0, le=MAX_SAFE_INT)
    end_ms: int = Field(ge=0, le=MAX_SAFE_INT)
    leaf_count: int = Field(ge=0, le=MAX_SAFE_INT)
    root: Hex64
    prev: Hex64 = Field(description="hash of the previous period's header, 64 zeros for the first period")
    revenue_uusd: dict[str, SafeInt] = Field(default_factory=dict, description="by rail")
    demand: dict[str, DemandStat] = Field(default_factory=dict, description="by demand class, this period")
    demand_window: dict[str, DemandStat] = Field(
        default_factory=dict,
        description="by demand class, distinct renters over the demand window ending with this period",
    )
    up_ms: int = Field(ge=0, le=MAX_SAFE_INT, description="milliseconds the gateway's ledger ticker ran in this period")
    available_root: Hex64 = Field(description="root over the sorted entries device_pub|admitted_ms|leases|failures")
    available_count: int = Field(ge=0, le=MAX_SAFE_INT, description="number of available-set entries")
    buybacks: list[BuybackRef] = Field(default_factory=list)
    gamma_spent_cum_uusd: int = Field(
        default=0, ge=0, le=MAX_SAFE_INT,
        description="uusd of gamma the linked renter hotkeys spent at the service hotkey, cumulative")
    gamma_block: int = Field(default=0, ge=0, le=MAX_SAFE_INT,
                             description="finalized block at which gamma_spent_cum_uusd was read")
    gamma_revenue_cum_uusd: int = Field(
        default=0, ge=0, le=MAX_SAFE_INT,
        description="net gamma revenue of every period up to this one: the previous header's value plus this "
                    "period's revenue_uusd['gamma']")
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
