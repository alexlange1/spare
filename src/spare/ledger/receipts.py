"""Verification of phone-signed session receipts (D7, ``spare.protocol.receipts``).

The same walk serves two callers:

* the gateway, which checks each receipt as it arrives against the last accepted one
  (:func:`next_receipt_problem`, one signature per receipt) and bills only the longest valid prefix of a lease's
  receipts (:func:`valid_prefix`), so every leaf it publishes verifies;
* validators, which check sampled leaves (:func:`verify_receipts`) and look for overlapping leases of one
  phone (:func:`find_overlaps`).

Checks, in order, for receipt ``i`` (the walk stops at the first failure):

1. the body names the lease, phone, miner and gateway nonce under check (``RECEIPT_BINDING``: it is not a
   receipt for this lease);
2. ``seq == i``; START first, no START after it, nothing after END (``RECEIPT_SEQ``);
3. ``t_ms`` within ``[start_ms - tol, end_ms + tol]``, non-decreasing, consecutive receipts at most
   1.5 x ``receipt_interval_ms`` apart; ``served_ms`` non-decreasing and ``<= t_ms - start.t_ms + tol``
   (``RECEIPT_TIME``);
4. the ``K_id`` signature over :func:`spare.protocol.receipts.receipt_preimage` (``RECEIPT_SIG``).

Before the walk, the identity key must be a P-256 SPKI (``RECEIPT_SIG``) whose ``device_pub`` is the
lease's (``RECEIPT_BINDING``).

Leaf-level checks: ``receipt_count`` and ``receipts_root`` recompute (``RECEIPT_ROOT``) and
``billed_ms <= last valid served_ms`` (``RECEIPT_BILLED``).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric import ec

from ..crypto import p256
from ..crypto.canonical import dumps
from ..crypto.merkle import merkle_root_hex
from ..protocol.attest import device_pub_from_spki
from ..protocol.common import b64d
from ..protocol.ledger import LeafKind, LedgerLeaf
from ..protocol.receipts import Receipt, ReceiptKind, receipt_preimage
from ..protocol.status import RejectReason

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ReceiptContext:
    """What receipts are checked against: a lease's facts and, once a leaf exists, its claims.

    ``billed_ms``, ``receipts_root`` and ``receipt_count`` are None while the lease is still open (the
    gateway checks a live receipt stream) and set when checking a published leaf.
    """

    lease_id: str
    device_pub: str
    miner_hotkey: str
    gateway_nonce: str
    start_ms: int
    end_ms: int
    billed_ms: int | None = None
    receipts_root: str | None = None
    receipt_count: int | None = None

    @classmethod
    def from_leaf(cls, leaf: LedgerLeaf) -> ReceiptContext:
        """Context for a published leaf (adjustment leaves carry no receipts)."""
        return cls(
            lease_id=leaf.lease_id,
            device_pub=leaf.device_pub,
            miner_hotkey=leaf.miner_hotkey,
            gateway_nonce=leaf.gateway_nonce,
            start_ms=leaf.start_ms,
            end_ms=leaf.end_ms,
            billed_ms=leaf.billed_ms,
            receipts_root=leaf.receipts_root,
            receipt_count=leaf.receipt_count,
        )


class ReceiptVerdict(NamedTuple):
    """Result of :func:`verify_receipts`; unpacks as ``ok, reasons, last_valid_served_ms``."""

    ok: bool
    reasons: tuple[RejectReason, ...]
    last_valid_served_ms: int


class PrefixResult(NamedTuple):
    """The longest valid prefix of a receipt list and why the walk stopped (empty if it did not)."""

    receipts: tuple[Receipt, ...]
    reasons: tuple[RejectReason, ...]


@dataclass(frozen=True)
class Overlap:
    """Two lease leaves of one phone whose ``[start_ms, end_ms)`` intervals intersect."""

    device_pub: str
    first_lease_id: str
    second_lease_id: str


def receipts_root(receipts: Iterable[Receipt]) -> str:
    """RFC 6962 root over ``canonical(Receipt)`` in seq order (empty list: ``SHA256("")``)."""
    ordered = sorted(receipts, key=lambda r: r.body.seq)
    return merkle_root_hex([dumps(r) for r in ordered])


def _binding_ok(receipt: Receipt, ctx: ReceiptContext) -> bool:
    b = receipt.body
    return (
        b.lease_id == ctx.lease_id
        and b.device_pub == ctx.device_pub
        and b.miner_hotkey == ctx.miner_hotkey
        and b.gateway_nonce == ctx.gateway_nonce
    )


def _sequence_ok(index: int, receipt: Receipt, prev: Receipt | None) -> bool:
    b = receipt.body
    if b.seq != index:
        return False
    if prev is None:
        return b.kind is ReceiptKind.START
    return b.kind is not ReceiptKind.START and prev.body.kind is not ReceiptKind.END


def _timing_ok(
    receipt: Receipt, prev: Receipt | None, start: Receipt, ctx: ReceiptContext, interval_ms: int, tol_ms: int
) -> bool:
    b = receipt.body
    if not ctx.start_ms - tol_ms <= b.t_ms <= ctx.end_ms + tol_ms:
        return False
    if b.served_ms > b.t_ms - start.body.t_ms + tol_ms:
        return False
    if prev is None:
        return True
    gap = b.t_ms - prev.body.t_ms
    return 0 <= gap and 2 * gap <= 3 * interval_ms and b.served_ms >= prev.body.served_ms


def _signature_ok(receipt: Receipt, key: ec.EllipticCurvePublicKey) -> bool:
    try:
        sig = b64d(receipt.sig)
    except ValueError:
        return False
    return p256.verify(key, receipt_preimage(receipt.body), sig)


def identity_key(identity_spki_der: bytes, device_pub: str) -> ec.EllipticCurvePublicKey | RejectReason:
    """The phone's ``K_id`` that signs a lease's receipts, or why none of them can verify: not a P-256 SPKI
    (``RECEIPT_SIG``) or not the lease's ``device_pub`` (``RECEIPT_BINDING``)."""
    try:
        key = p256.load_spki(identity_spki_der)
    except p256.P256Error:
        logger.debug("receipt check: identity key is not a P-256 SPKI")
        return RejectReason.RECEIPT_SIG
    if device_pub_from_spki(identity_spki_der) != device_pub:
        return RejectReason.RECEIPT_BINDING
    return key


def next_receipt_problem(
    receipt: Receipt,
    prev: Receipt | None,
    start: Receipt | None,
    key: ec.EllipticCurvePublicKey,
    ctx: ReceiptContext,
    receipt_interval_ms: int,
    tolerance_ms: int,
) -> RejectReason | None:
    """Why ``receipt`` cannot extend a valid prefix whose last receipt is ``prev`` and whose START receipt is
    ``start`` (both None for the first receipt), or None if it can. :func:`valid_prefix` is this check applied
    receipt by receipt."""
    index = 0 if prev is None else prev.body.seq + 1
    if not _binding_ok(receipt, ctx):
        return RejectReason.RECEIPT_BINDING
    if not _sequence_ok(index, receipt, prev):
        return RejectReason.RECEIPT_SEQ
    if not _timing_ok(receipt, prev, receipt if start is None else start, ctx, receipt_interval_ms, tolerance_ms):
        return RejectReason.RECEIPT_TIME
    if not _signature_ok(receipt, key):
        return RejectReason.RECEIPT_SIG
    return None


def valid_prefix(
    receipts: Sequence[Receipt],
    identity_spki_der: bytes,
    ctx: ReceiptContext,
    receipt_interval_ms: int,
    tolerance_ms: int,
) -> PrefixResult:
    """Longest prefix of ``receipts`` (in the given order) that passes every per-receipt check."""
    if receipt_interval_ms <= 0 or tolerance_ms < 0:
        raise ValueError("receipt_interval_ms must be > 0 and tolerance_ms >= 0")
    if not receipts:
        return PrefixResult((), ())
    key = identity_key(identity_spki_der, ctx.device_pub)
    if isinstance(key, RejectReason):
        return PrefixResult((), (key,))

    accepted: list[Receipt] = []
    for receipt in receipts:
        reason = next_receipt_problem(receipt, accepted[-1] if accepted else None, accepted[0] if accepted else None,
                                      key, ctx, receipt_interval_ms, tolerance_ms)
        if reason is not None:
            logger.debug(
                "receipt walk stopped",
                extra={"lease_id": ctx.lease_id, "seq": receipt.body.seq, "reason": reason.value},
            )
            return PrefixResult(tuple(accepted), (reason,))
        accepted.append(receipt)
    return PrefixResult(tuple(accepted), ())


def verify_receipts(
    receipts: Sequence[Receipt],
    identity_spki_der: bytes,
    facts: LedgerLeaf | ReceiptContext,
    receipt_interval_ms: int,
    tolerance_ms: int,
) -> ReceiptVerdict:
    """Check a lease's receipts against its leaf (or open-lease facts). See the module docstring."""
    ctx = ReceiptContext.from_leaf(facts) if isinstance(facts, LedgerLeaf) else facts
    prefix, reasons = valid_prefix(receipts, identity_spki_der, ctx, receipt_interval_ms, tolerance_ms)
    found = list(reasons)
    last_served = prefix[-1].body.served_ms if prefix else 0
    if ctx.receipt_count is not None and ctx.receipt_count != len(receipts):
        found.append(RejectReason.RECEIPT_ROOT)
    if ctx.receipts_root is not None and receipts_root(receipts) != ctx.receipts_root:
        found.append(RejectReason.RECEIPT_ROOT)
    if ctx.billed_ms is not None and ctx.billed_ms > last_served:
        found.append(RejectReason.RECEIPT_BILLED)
    unique = tuple(dict.fromkeys(found))
    return ReceiptVerdict(not unique, unique, last_served)


def find_overlaps(leaves: Iterable[LedgerLeaf]) -> list[Overlap]:
    """Lease leaves of the same ``device_pub`` whose half-open ``[start_ms, end_ms)`` intervals intersect.

    Adjustment leaves are ignored and identical copies of one leaf count once, so callers may pass the
    leaves of several period files. Two different lease leaves with the same ``lease_id`` are reported
    as overlapping when their intervals intersect. Each offending leaf is paired with the earlier-ending
    leaf it collides with.
    """
    by_device: dict[str, list[LedgerLeaf]] = {}
    for leaf in dict.fromkeys(lf for lf in leaves if lf.kind is LeafKind.LEASE):
        by_device.setdefault(leaf.device_pub, []).append(leaf)

    overlaps: list[Overlap] = []
    for device_pub in sorted(by_device):
        ordered = sorted(by_device[device_pub], key=lambda lf: (lf.start_ms, lf.end_ms, lf.lease_id))
        reach: LedgerLeaf | None = None  # leaf with the latest end so far
        for leaf in ordered:
            if reach is not None and leaf.start_ms < reach.end_ms and leaf.start_ms < leaf.end_ms:
                overlaps.append(Overlap(device_pub, reach.lease_id, leaf.lease_id))
            if reach is None or leaf.end_ms > reach.end_ms:
                reach = leaf
    return overlaps
