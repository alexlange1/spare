"""Refunds (adjustment leaves) checked against the card leases they correct (lead decision H.1).

The gateway takes a refund back as an adjustment leaf on a card lease leaf it published earlier (ARCHITECTURE §7
"Refunds"), and the scorer charges it to that lease's miner whatever the miner's phones do now, so a gateway could
grief a miner with invented refunds. Validators therefore keep an index of the card lease leaves and card adjustments
of GOOD periods for :data:`CARD_INDEX_DAYS` days (``card_leases``, ``card_adjustments``), and an adjustment of a GOOD
period counts only if

* it is on the card rail (only card payments are refunded): else ``not_card``;
* it names a card lease leaf of a GOOD period at its ``ref_period``: else ``no_lease``;
* with that lease's ``miner_hotkey`` and ``device_pub``: else ``lease_mismatch``;
* and the lease's adjustments, in ledger order (period, then ``adj_seq``), never take back more than its amount:
  else ``exceeds_lease`` for each one past it.

An adjustment of a lease older than the oldest period this validator can check (the first period it verified a file
for, or the index's horizon) cannot be checked and counts as published. :func:`check_adjustments` is pure, so honest
validators with the same index agree; the status API counts the ignored adjustments by reason.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from enum import StrEnum

from ..protocol.ledger import LedgerLeaf, Rail
from .store import CardAdjustmentRow, CardLeaseRow

CARD_INDEX_DAYS = 180
DAY_MS = 86_400_000


class IgnoredAdjustment(StrEnum):
    """Why an adjustment leaf does not count (the status API's ``ignored_adjustments`` keys)."""

    NOT_CARD = "not_card"
    NO_LEASE = "no_lease"
    LEASE_MISMATCH = "lease_mismatch"
    EXCEEDS_LEASE = "exceeds_lease"


def card_floor(last_period: int, period_ms: int) -> int:
    """The oldest ledger period the card lease index keeps when the scoring window ends at ``last_period``."""
    kept = -(-(CARD_INDEX_DAYS * DAY_MS) // period_ms)  # ceil
    return last_period - kept


def adjustment_row(leaf: LedgerLeaf) -> CardAdjustmentRow:
    """An adjustment leaf in the index's shape."""
    return CardAdjustmentRow(leaf.lease_id, leaf.adj_seq, leaf.period, leaf.ref_period or 0, leaf.miner_hotkey,
                             leaf.device_pub, leaf.amount_uusd)


def lease_row(leaf: LedgerLeaf) -> CardLeaseRow:
    """A card lease leaf in the index's shape."""
    return CardLeaseRow(leaf.lease_id, leaf.period, leaf.miner_hotkey, leaf.device_pub, leaf.amount_uusd)


def check_adjustments(adjustments: Iterable[LedgerLeaf], leases: Mapping[str, CardLeaseRow],
                      history: Iterable[CardAdjustmentRow], *, floor: int
                      ) -> dict[tuple[str, int], IgnoredAdjustment]:
    """The ``(lease_id, adj_seq)`` of every adjustment in ``adjustments`` (those of the window's GOOD periods) that
    does not count, with the reason (see the module docstring).

    ``leases`` holds the indexed card lease leaves by ``lease_id``, ``history`` every indexed card adjustment of those
    leases (the window's own may be among them), and ``floor`` is the oldest lease period this validator can check.
    """
    ignored: dict[tuple[str, int], IgnoredAdjustment] = {}
    checked: set[CardAdjustmentRow] = set()
    for leaf in adjustments:
        key = (leaf.lease_id, leaf.adj_seq)
        lease = leases.get(leaf.lease_id)
        if leaf.rail is not Rail.CARD:
            ignored[key] = IgnoredAdjustment.NOT_CARD
        elif (leaf.ref_period or 0) < floor:
            continue  # its lease is older than anything this validator can check: it counts as published
        elif lease is None or lease.period != leaf.ref_period:
            ignored[key] = IgnoredAdjustment.NO_LEASE
        elif (lease.miner_hotkey, lease.device_pub) != (leaf.miner_hotkey, leaf.device_pub):
            ignored[key] = IgnoredAdjustment.LEASE_MISMATCH
        else:
            checked.add(adjustment_row(leaf))
    refunds: dict[str, set[CardAdjustmentRow]] = defaultdict(set)  # every adjustment of a lease, each copy once
    for row in (*history, *checked):
        lease = leases.get(row.lease_id)
        if lease is not None and (row.ref_period, row.miner_hotkey, row.device_pub) == (
                lease.period, lease.miner_hotkey, lease.device_pub):
            refunds[row.lease_id].add(row)
    for lease_id in sorted({row.lease_id for row in checked}):
        taken = 0
        for row in sorted(refunds[lease_id], key=lambda r: (r.period, r.adj_seq, r.amount_uusd)):
            if taken - row.amount_uusd > leases[lease_id].amount_uusd:
                if row in checked:
                    ignored[(lease_id, row.adj_seq)] = IgnoredAdjustment.EXCEEDS_LEASE
                continue
            taken -= row.amount_uusd
    return ignored
