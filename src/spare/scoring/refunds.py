"""Refund debts (docs/ARCHITECTURE.md §10.8; lead decisions C.4, N.1 and N.2).

A card refund (a checked adjustment leaf, :class:`~spare.scoring.inputs.Refund`) takes back usage pay its miner may
already have earned, so the scorer charges it as a debt against a miner's weight:

* **Debts follow the phone.** A refund is charged to the uid that holds its leaf's phone now: the scored device with
  the refunded lease's ``device_id`` (the device that counts for it first, then the one verified most recently), else
  the uid of the lease's miner hotkey. Moving the phone to a fresh hotkey, or unplugging it, does not shed its
  chargebacks. A refund nobody can be charged for (its phone held by no scored device, its hotkey registered nowhere)
  is unrecovered and counted.
* **Debt lookback.** Each refund counts in the :data:`DEBT_LOOKBACK_WINDOWS` windows whose debt lookback (that many
  windows, ending with the card periods) holds its period, at ``1 / DEBT_LOOKBACK_WINDOWS`` of its amount each, so a
  miner with weight only now and then still repays it.
* The debt is the usage pay the refunded revenue could have earned, ``κ × β × |amount|`` at TAO/USD
  (:func:`spare.scoring.usage.compute_usage`), taken from the debtor's weight
  (:func:`spare.scoring.weights.combine_weights`).

Everything here is a pure function of published data (the period files' refunds, the validator's verified phones and
the metagraph), so validators with the same history agree.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fractions import Fraction

from .inputs import DeviceRecord, Refund

DEBT_LOOKBACK_WINDOWS = 7


@dataclass(frozen=True)
class RefundCharges:
    """The refunds of the debt lookback as debts: per uid what it is charged in this window, and what nobody can be
    charged for (the number of refunds and their full amount)."""

    debts_uusd: Mapping[int, Fraction]
    unrecovered: int
    unrecovered_uusd: int


def phone_holders(devices: Iterable[DeviceRecord], eligible: frozenset[str]) -> dict[str, int]:
    """``device_id → uid`` of the scored device holding each verified phone: the one that counts (``eligible``) first,
    then the one verified most recently, then the lowest ``device_pub``."""
    best: dict[str, tuple[tuple[bool, int, str], int]] = {}
    for d in devices:
        if not d.verified_attest_periods:
            continue  # never verified: its device_id is a placeholder, not a phone
        rank = (d.device_pub not in eligible, -max(d.verified_attest_periods), d.device_pub)
        if d.device_id not in best or rank < best[d.device_id][0]:
            best[d.device_id] = (rank, d.uid)
    return {device_id: uid for device_id, (_, uid) in sorted(best.items())}


def charge_refunds(refunds: Iterable[Refund], *, device_ids: Mapping[str, str], holders: Mapping[str, int],
                   uids: Mapping[str, int]) -> RefundCharges:
    """Charge each refund to the uid holding its phone (``device_ids`` maps its ``device_pub`` to the phone,
    ``holders`` the phone to a uid), else to its miner hotkey's uid (``uids``), at ``1 / DEBT_LOOKBACK_WINDOWS`` of its
    amount."""
    debts: dict[int, Fraction] = defaultdict(Fraction)
    unrecovered = unrecovered_uusd = 0
    for refund in sorted(refunds, key=lambda r: (r.lease_id, r.adj_seq)):
        device_id = device_ids.get(refund.device_pub)
        uid = holders.get(device_id) if device_id is not None else None
        if uid is None:
            uid = uids.get(refund.miner_hotkey)
        if uid is None:
            unrecovered += 1
            unrecovered_uusd -= refund.amount_uusd
            continue
        debts[uid] += Fraction(-refund.amount_uusd, DEBT_LOOKBACK_WINDOWS)
    return RefundCharges(debts_uusd={uid: d for uid, d in sorted(debts.items()) if d > 0}, unrecovered=unrecovered,
                         unrecovered_uusd=unrecovered_uusd)
