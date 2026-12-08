"""Building ledger leaves from the gateway's facts (D4, D7, ``spare.protocol.ledger``).

* ``billed_ms = min(metered_ms, served_ms of the last receipt in the longest valid prefix)``; a lease with
  no valid receipt bills 0.
* ``amount_uusd = billed_ms * price // 60_000``.
* ``receipts_root`` = RFC 6962 root over ``canonical(Receipt)`` of that prefix in seq order. Receipts past
  the first invalid one are left out of the leaf (and must not be served for it).
* ``period = end_ms // period_ms`` (gateway clock).
* Renter pseudonym ``HMAC-SHA256(pepper, renter_ref || iso_week)`` with the ISO week of the lease's
  ``end_ms`` (stable for seven days so validators can cap per renter, unlinkable across weeks);
  ``payment_ref = HMAC-SHA256(pepper, rail || ":" || rail_ref)``.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import NamedTuple

from pydantic import ValidationError

from ..crypto.merkle import MerkleError, sorted_ascii_root
from ..protocol.ledger import AllocMode, AvailableEntry, LeafKind, LedgerLeaf, Rail
from ..protocol.receipts import Receipt
from ..protocol.status import RejectReason
from .errors import LeafBuildError
from .receipts import ReceiptContext, receipts_root, valid_prefix

MS_PER_MIN = 60_000
MIN_PEPPER_BYTES = 16


def iso_week(at_ms: int) -> str:
    """ISO 8601 week of a gateway timestamp (UTC), e.g. ``2026-W50``."""
    year, week, _ = datetime.fromtimestamp(at_ms // 1000, tz=UTC).isocalendar()
    return f"{year:04d}-W{week:02d}"


def _hmac_hex(pepper: bytes, message: bytes) -> str:
    if len(pepper) < MIN_PEPPER_BYTES:
        raise LeafBuildError(f"the pepper must be at least {MIN_PEPPER_BYTES} bytes")
    return hmac.new(pepper, message, hashlib.sha256).hexdigest()


def renter_pseudonym(pepper: bytes, renter_ref: str, at_ms: int) -> str:
    """Weekly renter pseudonym: ``HMAC-SHA256(pepper, renter_ref || iso_week(at_ms))``."""
    return _hmac_hex(pepper, renter_ref.encode() + iso_week(at_ms).encode())


def payment_ref(pepper: bytes, rail: Rail, rail_ref: str) -> str:
    """Payment reference: ``HMAC-SHA256(pepper, rail || ":" || rail_ref)``, never a plain hash."""
    return _hmac_hex(pepper, f"{rail.value}:{rail_ref}".encode())


def billed_amount_uusd(billed_ms: int, price_uusd_per_min: int) -> int:
    """``floor(billed_ms * price / 60_000)`` in micro-USD."""
    return billed_ms * price_uusd_per_min // MS_PER_MIN


@dataclass(frozen=True)
class Candidate:
    """A rentable phone the allocation rule considered."""

    device_pub: str
    idle_since_ms: int

    @property
    def entry(self) -> str:
        """The ASCII string rooted in ``candidates_root``: ``device_pub|idle_since_ms``."""
        return f"{self.device_pub}|{self.idle_since_ms}"


def candidates_root(candidates: Iterable[Candidate]) -> str:
    """RFC 6962 root over the sorted ``device_pub|idle_since_ms`` strings."""
    return sorted_ascii_root(c.entry for c in candidates)


def available_root(entries: Iterable[AvailableEntry]) -> str:
    """RFC 6962 root over the sorted ``device_pub|admitted_ms|leases|failures`` strings of a period's phones."""
    return sorted_ascii_root(e.entry for e in entries)


@dataclass(frozen=True)
class LeaseFacts:
    """What the gateway knows about a finished lease (gateway clock for every ``*_ms``)."""

    lease_id: str
    miner_hotkey: str
    device_pub: str
    gateway_nonce: str
    renter_ref: str
    rail: Rail
    rail_ref: str
    price_uusd_per_min: int
    metered_ms: int
    start_ms: int
    end_ms: int
    demand_class: str
    alloc: AllocMode
    candidates: tuple[Candidate, ...] = field(default_factory=tuple)
    filter_model: str | None = None
    filter_country: str | None = None
    filter_android_min: int | None = None


class BuiltLeaf(NamedTuple):
    """A lease leaf, the receipts rooted in it (serve exactly these) and why later receipts were dropped."""

    leaf: LedgerLeaf
    receipts: tuple[Receipt, ...]
    dropped_reasons: tuple[RejectReason, ...]


def build_lease_leaf(
    facts: LeaseFacts,
    receipts: Sequence[Receipt],
    *,
    identity_spki_der: bytes,
    pepper: bytes,
    period_ms: int,
    receipt_interval_ms: int,
    tolerance_ms: int,
) -> BuiltLeaf:
    """Build the lease leaf for a finished lease. Receipts may arrive in any order; they are walked by seq."""
    if period_ms <= 0:
        raise LeafBuildError("period_ms must be > 0")
    if not 0 <= facts.metered_ms <= facts.end_ms - facts.start_ms:
        raise LeafBuildError("metered_ms must lie between 0 and the lease duration")
    ctx = ReceiptContext(
        lease_id=facts.lease_id,
        device_pub=facts.device_pub,
        miner_hotkey=facts.miner_hotkey,
        gateway_nonce=facts.gateway_nonce,
        start_ms=facts.start_ms,
        end_ms=facts.end_ms,
    )
    ordered = sorted(receipts, key=lambda r: r.body.seq)
    prefix, dropped = valid_prefix(ordered, identity_spki_der, ctx, receipt_interval_ms, tolerance_ms)
    served_ms = prefix[-1].body.served_ms if prefix else 0
    billed_ms = min(facts.metered_ms, served_ms)
    try:
        leaf = LedgerLeaf(
            kind=LeafKind.LEASE,
            lease_id=facts.lease_id,
            period=facts.end_ms // period_ms,
            miner_hotkey=facts.miner_hotkey,
            device_pub=facts.device_pub,
            renter=renter_pseudonym(pepper, facts.renter_ref, facts.end_ms),
            rail=facts.rail,
            payment_ref=payment_ref(pepper, facts.rail, facts.rail_ref),
            price_uusd_per_min=facts.price_uusd_per_min,
            billed_ms=billed_ms,
            amount_uusd=billed_amount_uusd(billed_ms, facts.price_uusd_per_min),
            demand_class=facts.demand_class,
            start_ms=facts.start_ms,
            end_ms=facts.end_ms,
            receipts_root=receipts_root(prefix),
            receipt_count=len(prefix),
            gateway_nonce=facts.gateway_nonce,
            alloc=facts.alloc,
            filter_model=facts.filter_model,
            filter_country=facts.filter_country,
            filter_android_min=facts.filter_android_min,
            candidate_count=len(facts.candidates),
            candidates_root=candidates_root(facts.candidates),
        )
    except (ValidationError, MerkleError) as exc:
        raise LeafBuildError(f"lease {facts.lease_id}: {exc}") from exc
    return BuiltLeaf(leaf, prefix, dropped)


def build_adjustment_leaf(
    original: LedgerLeaf,
    *,
    period: int,
    adj_seq: int,
    amount_uusd: int,
    already_adjusted_uusd: int = 0,
) -> LedgerLeaf:
    """A correction (refund) of a lease leaf, recorded in the period it is created in.

    ``amount_uusd`` is <= 0; together with earlier adjustments (``already_adjusted_uusd``, also <= 0) it
    may never refund more than the lease charged. The adjustment copies the lease's identity and allocation
    fields, carries no billed time or receipts and points back with ``ref_period``.
    """
    if original.kind is not LeafKind.LEASE:
        raise LeafBuildError("only lease leaves can be adjusted")
    if amount_uusd > 0 or already_adjusted_uusd > 0:
        raise LeafBuildError("adjustments are non-positive")
    if original.amount_uusd + already_adjusted_uusd + amount_uusd < 0:
        raise LeafBuildError("adjustments would refund more than the lease charged")
    if period < original.period:
        raise LeafBuildError("an adjustment cannot precede the leaf it corrects")
    try:
        return LedgerLeaf(
            **{
                **original.model_dump(),
                "kind": LeafKind.ADJUSTMENT,
                "adj_seq": adj_seq,
                "ref_period": original.period,
                "period": period,
                "billed_ms": 0,
                "amount_uusd": amount_uusd,
                "receipts_root": receipts_root(()),
                "receipt_count": 0,
            }
        )
    except ValidationError as exc:
        raise LeafBuildError(f"lease {original.lease_id}: {exc}") from exc
